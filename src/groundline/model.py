"""Supervised gradient boosting and an isolation-forest baseline.

The split is temporal. Thresholds are chosen on a validation slice cut from the
end of the training period and then frozen. Test flows are not used to fit the
model or to pick the threshold.

Source and destination addresses, the label, the attack category, and the
author-computed ``ct_*`` aggregates are not features. See ``schema.MODEL_FEATURES``.
"""

from __future__ import annotations

from datetime import UTC, datetime

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.preprocessing import OrdinalEncoder

from groundline.schema import MODEL_CATEGORICAL, MODEL_FEATURES, MODEL_NUMERIC


def _rate(series: pd.Series) -> float | None:
    if len(series) == 0:
        return None
    return float(series.mean())


def _safe_auc(y_true: np.ndarray, scores: np.ndarray) -> float | None:
    if len(np.unique(y_true)) < 2:
        return None
    return float(roc_auc_score(y_true, scores))


def _safe_ap(y_true: np.ndarray, scores: np.ndarray) -> float | None:
    if len(np.unique(y_true)) < 2:
        return None
    return float(average_precision_score(y_true, scores))


def _binary_metrics(y_true: np.ndarray, scores: np.ndarray, threshold: float) -> dict:
    pred = (scores >= threshold).astype(int)
    tn, fp, fn, tp = (int(v) for v in confusion_matrix(y_true, pred, labels=[0, 1]).ravel())
    return {
        "threshold": float(threshold),
        "precision": float(precision_score(y_true, pred, zero_division=0)),
        "recall": float(recall_score(y_true, pred, zero_division=0)),
        "f1": float(f1_score(y_true, pred, zero_division=0)),
        "roc_auc": _safe_auc(y_true, scores),
        "average_precision": _safe_ap(y_true, scores),
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def best_f1_threshold(y_true: np.ndarray, scores: np.ndarray) -> tuple[float, float | None]:
    """Pick a threshold on validation scores. Higher scores mean more attack-like."""
    if len(y_true) == 0 or len(np.unique(y_true)) < 2:
        return 0.5, None
    candidates = np.unique(np.quantile(scores, np.linspace(0.01, 0.99, 99)))
    best_t = float(candidates[0])
    best_f1 = -1.0
    for threshold in candidates:
        f1 = float(f1_score(y_true, scores >= threshold, zero_division=0))
        if f1 > best_f1:
            best_f1 = f1
            best_t = float(threshold)
    return best_t, best_f1


def _downsample(values: np.ndarray, limit: int = 300) -> list[float]:
    if len(values) <= limit:
        return [float(v) for v in values]
    index = np.linspace(0, len(values) - 1, limit).astype(int)
    return [float(v) for v in values[index]]


def _prepare(frame: pd.DataFrame) -> tuple[pd.DataFrame, np.ndarray]:
    missing = [column for column in MODEL_FEATURES if column not in frame.columns]
    if missing:
        raise ValueError(f"model frame is missing features: {missing}")
    matrix = frame.loc[:, MODEL_FEATURES].copy()
    for column in MODEL_CATEGORICAL:
        matrix[column] = matrix[column].fillna("missing").astype(str)
    for column in MODEL_NUMERIC:
        matrix[column] = pd.to_numeric(matrix[column], errors="coerce")
    labels = frame["is_attack"].astype(int).to_numpy()
    return matrix, labels


def _transformer() -> ColumnTransformer:
    encoder = OrdinalEncoder(
        handle_unknown="use_encoded_value",
        unknown_value=-1,
        encoded_missing_value=-1,
    )
    return ColumnTransformer(
        [
            ("cat", encoder, MODEL_CATEGORICAL),
            ("num", "passthrough", MODEL_NUMERIC),
        ],
        remainder="drop",
    )


def _examples(frame: pd.DataFrame, scores: np.ndarray, limit: int = 12) -> list[dict]:
    columns = ["src_ip", "dst_ip", "dst_port", "stime", "attack_category", "is_attack"]
    view = frame.loc[:, columns].copy()
    view["score"] = scores
    view = view.sort_values("score", ascending=False).head(limit)
    records = []
    for row in view.itertuples(index=False):
        stime = int(row.stime)
        records.append(
            {
                "src_ip": None if pd.isna(row.src_ip) else str(row.src_ip),
                "dst_ip": None if pd.isna(row.dst_ip) else str(row.dst_ip),
                "dst_port": None if pd.isna(row.dst_port) else int(row.dst_port),
                "stime": stime,
                "event_time_utc": datetime.fromtimestamp(stime, tz=UTC).strftime(
                    "%Y-%m-%d %H:%M:%S UTC"
                ),
                "attack_category": (
                    None if pd.isna(row.attack_category) else str(row.attack_category)
                ),
                "is_attack": int(row.is_attack),
                "score": float(row.score),
            }
        )
    return records


def train_and_evaluate(
    fit: pd.DataFrame,
    validation: pd.DataFrame,
    test: pd.DataFrame,
    seed: int = 42,
    max_if_rows: int = 80_000,
) -> dict:
    """Fit on ``fit``, choose thresholds on ``validation``, score ``test`` once."""
    if fit.empty or test.empty:
        raise ValueError("fit and test frames must both be non-empty")
    if fit["is_attack"].nunique() < 2:
        raise ValueError("fitting slice contains a single class; refusing to train")

    x_fit, y_fit = _prepare(fit)
    x_val, y_val = _prepare(validation) if not validation.empty else (fit.iloc[0:0], np.array([]))
    x_test, y_test = _prepare(test)

    pre = _transformer()
    x_fit_m = pre.fit_transform(x_fit)
    x_val_m = pre.transform(x_val) if len(x_val) else np.empty((0, x_fit_m.shape[1]))
    x_test_m = pre.transform(x_test)

    early = len(fit) >= 200
    clf_kwargs = {
        "learning_rate": 0.08,
        "max_iter": 200,
        "max_leaf_nodes": 31,
        "min_samples_leaf": 20 if len(fit) >= 1000 else 5,
        "l2_regularization": 0.1,
        "early_stopping": early,
        "n_iter_no_change": 10,
        "random_state": seed,
        "class_weight": "balanced",
        "categorical_features": list(range(len(MODEL_CATEGORICAL))),
    }
    if early:
        clf_kwargs["validation_fraction"] = 0.1
    clf = HistGradientBoostingClassifier(**clf_kwargs)
    clf.fit(x_fit_m, y_fit)
    val_proba = clf.predict_proba(x_val_m)[:, 1] if len(x_val_m) else np.array([])
    test_proba = clf.predict_proba(x_test_m)[:, 1]
    if len(val_proba) and len(np.unique(y_val)) > 1:
        threshold, val_f1 = best_f1_threshold(y_val, val_proba)
        threshold_source = "validation F1, threshold frozen before test scoring"
    else:
        threshold, val_f1 = 0.5, None
        threshold_source = "default 0.5 because validation did not contain both classes"

    held_out = _binary_metrics(y_test, test_proba, threshold)
    at_half = _binary_metrics(y_test, test_proba, 0.5)
    if len(np.unique(y_test)) > 1:
        fpr, tpr, _ = roc_curve(y_test, test_proba)
        pr_precision, pr_recall, _ = precision_recall_curve(y_test, test_proba)
    else:
        fpr, tpr = [], []
        pr_precision, pr_recall = [], []

    forest = _isolation_forest(
        x_fit_m,
        y_fit,
        x_val_m,
        y_val,
        x_test_m,
        y_test,
        seed=seed,
        max_rows=max_if_rows,
    )
    return {
        "algorithm": "HistGradientBoostingClassifier",
        "positive_class": "attack (label = 1)",
        "features": list(MODEL_FEATURES),
        "excluded_note": (
            "Identifiers, labels, source and destination TTL, and UNSW-NB15 ct_* "
            "aggregates are not features. Categorical levels are fit on the fitting slice only."
        ),
        "fit_rows": int(len(fit)),
        "val_rows": int(len(validation)),
        "test_rows": int(len(test)),
        "fit_attack_rate": _rate(fit["is_attack"]),
        "val_attack_rate": _rate(validation["is_attack"]) if len(validation) else None,
        "test_attack_rate": _rate(test["is_attack"]),
        "n_iter": int(getattr(clf, "n_iter_", 0)),
        "threshold_source": threshold_source,
        "validation_f1": val_f1,
        **held_out,
        "precision_at_0_5": at_half["precision"],
        "recall_at_0_5": at_half["recall"],
        "f1_at_0_5": at_half["f1"],
        "roc": {
            "fpr": _downsample(np.asarray(fpr)),
            "tpr": _downsample(np.asarray(tpr)),
        },
        "pr": {
            "precision": _downsample(np.asarray(pr_precision)),
            "recall": _downsample(np.asarray(pr_recall)),
        },
        "examples": _examples(test, test_proba),
        "isolation_forest": forest,
    }


def _isolation_forest(
    x_fit: np.ndarray,
    y_fit: np.ndarray,
    x_val: np.ndarray,
    y_val: np.ndarray,
    x_test: np.ndarray,
    y_test: np.ndarray,
    seed: int,
    max_rows: int,
) -> dict:
    benign = x_fit[y_fit == 0]
    if len(benign) < 20:
        return {
            "algorithm": "IsolationForest",
            "status": "skipped",
            "reason": "fewer than 20 benign fitting flows",
        }
    rng = np.random.default_rng(seed)
    used = benign
    sampled = False
    if len(benign) > max_rows:
        used = benign[rng.choice(len(benign), size=max_rows, replace=False)]
        sampled = True
    model = IsolationForest(
        n_estimators=200,
        max_samples=min(4096, len(used)),
        contamination="auto",
        random_state=seed,
        n_jobs=-1,
    )
    model.fit(used)

    def _scores(matrix: np.ndarray) -> np.ndarray:
        if len(matrix) == 0:
            return np.array([])
        return -model.decision_function(matrix)

    val_scores = _scores(x_val)
    test_scores = _scores(x_test)
    if len(val_scores) and len(np.unique(y_val)) > 1:
        threshold, val_f1 = best_f1_threshold(y_val, val_scores)
        threshold_source = "validation F1 on the negated decision function"
    else:
        # decision_function is positive for inliers; the negated median of the
        # benign fit is a fallback, not a label-tuned operating point.
        threshold = float(np.median(_scores(used)))
        val_f1 = None
        threshold_source = "median benign anomaly score because validation lacked both classes"
    held_out = _binary_metrics(y_test, test_scores, threshold)
    if len(np.unique(y_test)) > 1:
        fpr, tpr, _ = roc_curve(y_test, test_scores)
    else:
        fpr, tpr = [], []
    return {
        "algorithm": "IsolationForest",
        "status": "fit",
        "fit_rows": int(len(used)),
        "fit_population": "benign fitting flows only",
        "sampled": sampled,
        "threshold_source": threshold_source,
        "validation_f1": val_f1,
        **held_out,
        "roc": {"fpr": _downsample(np.asarray(fpr)), "tpr": _downsample(np.asarray(tpr))},
    }
