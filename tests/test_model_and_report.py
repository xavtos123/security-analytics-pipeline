from pathlib import Path

import numpy as np
import pandas as pd

from groundline.model import best_f1_threshold, train_and_evaluate
from groundline.pipeline import default_config, run
from groundline.report import render_report

FIXTURE = Path(__file__).resolve().parents[0] / "fixtures" / "unsw_nb15_sample.csv"


def test_threshold_prefers_a_separating_cut():
    scores = np.array([0.1, 0.2, 0.8, 0.9])
    labels = np.array([0, 0, 1, 1])
    threshold, f1 = best_f1_threshold(labels, scores)
    assert f1 == 1
    assert 0.2 < threshold <= 0.8


def test_model_pipeline_end_to_end(tmp_path: Path):
    config = default_config(tmp_path)
    config.input_paths = [FIXTURE]
    config.max_train_rows = None
    config.max_val_rows = None
    config.driver_memory = "1g"
    config.shuffle_partitions = 2
    payload = run(config, stop_spark=False)

    model = payload["model"]
    for key in ("precision", "recall", "f1", "roc_auc"):
        assert key in model
    assert model["fit_rows"] > 0
    assert model["test_rows"] > 0
    assert model["fit_rows"] + model["val_rows"] + model["test_rows"] > 0
    for key in ("precision", "recall", "f1"):
        assert 0.0 <= model[key] <= 1.0
    assert model["roc_auc"] is None or 0.0 <= model["roc_auc"] <= 1.0
    assert model["confusion_matrix"][0][0] + model["confusion_matrix"][0][1] + model[
        "confusion_matrix"
    ][1][0] + model["confusion_matrix"][1][1] == model["test_rows"]
    forest = model["isolation_forest"]
    assert forest["status"] == "fit"
    assert forest["roc_auc"] is None or 0.0 <= forest["roc_auc"] <= 1.0
    assert "ct_srv_src" not in model["features"]
    assert "src_ip" not in model["features"]
    assert "sttl" not in model["features"]
    assert "dttl" not in model["features"]

    fit_pdf = pd.read_parquet(config.model_dir / "fit")
    val_pdf = pd.read_parquet(config.model_dir / "val")
    test_pdf = pd.read_parquet(config.model_dir / "test")
    assert float(fit_pdf["stime"].max()) < float(test_pdf["stime"].min())
    assert not val_pdf.empty
    assert float(fit_pdf["stime"].max()) < float(val_pdf["stime"].min())
    assert float(val_pdf["stime"].max()) < float(test_pdf["stime"].min())
    assert len(fit_pdf) + len(val_pdf) + len(test_pdf) == payload["ingest"]["rows"]
    assert model["threshold_source"].startswith("validation")

    assert payload["rules_full"]["alert_counts"]["vertical_port_scan"] >= 1
    assert payload["rules_full"]["alert_counts"]["horizontal_port_scan"] >= 1
    assert payload["rules_full"]["alert_counts"]["brute_force_auth"] >= 1
    assert (config.reports_dir / "summary.md").exists()
    assert (config.reports_dir / "summary.html").exists()
    assert (config.reports_dir / "metrics.json").exists()
    assert (config.reports_dir / "figures" / "roc.png").exists()
    assert any(config.curated_dir.glob("event_date=*"))


def test_train_frames_are_scored_without_spark():
    fit = _frame(["a"] * 30 + ["b"] * 30, [0] * 30 + [1] * 30, start=1)
    validation = _frame(["c"] * 10 + ["d"] * 10, [0] * 10 + [1] * 10, start=100)
    test = _frame(["e"] * 10 + ["f"] * 10, [0] * 10 + [1] * 10, start=200)
    result = train_and_evaluate(fit, validation, test, seed=1, max_if_rows=50)
    assert result["test_rows"] == 20
    assert 0.0 <= result["f1"] <= 1.0
    assert result["roc_auc"] is not None


def test_report_renders_minimal_context(tmp_path: Path):
    context = {
        "generated_at": "2026-11-29 00:00:00 UTC",
        "ingest": {
            "rows": 10,
            "attacks": 4,
            "attack_rate": 0.4,
            "input_files": ["fixture.csv"],
            "bytes_on_disk": 100,
            "rows_read": 11,
            "rows_corrupt": 1,
            "rows_dropped": 1,
            "min_stime": 1,
            "max_stime": 2,
            "src_ips": 3,
            "categories": [{"attack_category": "Normal", "flows": 6}],
            "hourly": [
                {"event_date": "2015-01-22", "hour": 1, "is_attack": 0, "flows": 6},
                {"event_date": "2015-01-22", "hour": 1, "is_attack": 1, "flows": 4},
            ],
        },
        "sampling": {
            "train_sampled": False,
            "train_rows_before_sample": 6,
            "val_sampled": False,
        },
        "test_quantile": 0.8,
        "test_cutoff": 1.5,
        "val_cutoff": 1.2,
        "thresholds": {
            "window": "60 seconds",
            "vertical_min_ports": 20,
            "horizontal_min_hosts": 15,
            "brute_min_flows": 10,
        },
        "rules_full": _rule_block(),
        "rules_test": _rule_block(),
        "top_alerts": [],
        "model": {
            "fit_rows": 4,
            "val_rows": 2,
            "test_rows": 4,
            "fit_attack_rate": 0.5,
            "precision": 0.5,
            "recall": 0.5,
            "f1": 0.5,
            "roc_auc": 0.5,
            "average_precision": 0.5,
            "threshold": 0.5,
            "threshold_source": "test",
            "f1_at_0_5": 0.5,
            "confusion_matrix": [[1, 1], [1, 1]],
            "roc": {"fpr": [0.0, 1.0], "tpr": [0.0, 1.0]},
            "pr": {"precision": [1.0], "recall": [1.0]},
            "examples": [],
            "isolation_forest": {"status": "skipped", "reason": "unit test"},
        },
        "driver_memory": "1g",
        "runtime_seconds": 1.0,
        "versions": {"pyspark": "3", "python": "3.12", "sklearn": "1"},
        "limitations": "Synthetic context for the renderer.",
    }
    render_report(context, tmp_path)
    assert (tmp_path / "summary.md").exists()
    assert "0.500" in (tmp_path / "summary.md").read_text(encoding="utf-8")


def _rule_block():
    empty = {
        "tp": 0,
        "fp": 0,
        "fn": 0,
        "flagged_flows": 0,
        "positive_flows": 0,
        "precision": None,
        "recall": None,
        "f1": None,
    }
    return {
        "alert_counts": {},
        "per_rule": {
            "vertical_port_scan": empty,
            "horizontal_port_scan": empty,
            "brute_force_auth": empty,
            "any": empty,
        },
        "reconnaissance": {"flows": 0, "either_scan_recall": None},
        "brute_force_recall_on_auth_attacks": None,
        "auth_attack_flows": 0,
    }


def _frame(sources: list[str], labels: list[int], start: int) -> pd.DataFrame:
    from groundline.schema import MODEL_CATEGORICAL, MODEL_NUMERIC

    rows = []
    for index, (src, label) in enumerate(zip(sources, labels, strict=True)):
        row = {column: float(index + 1) for column in MODEL_NUMERIC}
        row["dur"] = 0.01 if label else 1.0
        row["sttl"] = 254 if label else 31
        row["dbytes"] = 0 if label else 800
        row["dst_port"] = 80
        row["is_auth_port"] = 0
        row["is_auth_service"] = 0
        for column in MODEL_CATEGORICAL:
            row[column] = "int" if label else "con"
        row["src_ip"] = src
        row["dst_ip"] = "10.0.0.1"
        row["stime"] = start + index
        row["is_attack"] = label
        row["attack_category"] = "Generic" if label else "Normal"
        rows.append(row)
    return pd.DataFrame(rows)
