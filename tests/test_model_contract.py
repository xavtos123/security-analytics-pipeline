"""Leakage, frozen thresholds, and the model paths that refuse to fit."""

from __future__ import annotations

import pytest

from groundline.model import train_and_evaluate
from groundline.schema import LEAKAGE_COLUMNS, MODEL_FEATURES
from tests.frames import flow_matrix


def test_excluded_columns_cannot_separate_the_classes():
    fit = flow_matrix([0] * 40 + [1] * 40, start=0, separable=False)
    validation = flow_matrix([0] * 15 + [1] * 15, start=1_000, separable=False)
    test = flow_matrix([0] * 15 + [1] * 15, start=2_000, separable=False)
    # TTL, addresses, and ct_* track the label. Model features do not.
    assert set(fit["sttl"]) == {31, 254}
    result = train_and_evaluate(fit, validation, test, seed=0, max_if_rows=10)
    assert result["features"] == list(MODEL_FEATURES)
    assert set(result["features"]).isdisjoint(LEAKAGE_COLUMNS)
    assert result["roc_auc"] == pytest.approx(0.5)
    assert result["isolation_forest"]["status"] == "fit"
    assert result["isolation_forest"]["sampled"] is True
    assert result["isolation_forest"]["fit_rows"] == 10
    assert result["isolation_forest"]["roc_auc"] == pytest.approx(0.5, abs=1e-6)


def test_threshold_is_frozen_before_the_test_labels_are_seen():
    fit = flow_matrix([0] * 40 + [1] * 40, start=0)
    validation = flow_matrix([0] * 15 + [1] * 15, start=1_000)
    test_a = flow_matrix([0] * 15 + [1] * 15, start=2_000)
    test_b = test_a.copy()
    test_b["is_attack"] = 1 - test_b["is_attack"]

    held = train_and_evaluate(fit, validation, test_a, seed=0, max_if_rows=40)
    flipped = train_and_evaluate(fit, validation, test_b, seed=0, max_if_rows=40)

    assert held["threshold"] == flipped["threshold"]
    assert held["validation_f1"] == flipped["validation_f1"]
    assert "frozen" in held["threshold_source"]
    assert held["f1"] > 0.9
    assert flipped["f1"] < 0.5


def test_missing_validation_classes_fall_back_to_fixed_thresholds():
    fit = flow_matrix([0] * 30 + [1] * 30, start=0)
    test = flow_matrix([0] * 10 + [1] * 10, start=1_000)
    result = train_and_evaluate(fit, fit.iloc[0:0], test, seed=0, max_if_rows=30)
    assert result["threshold"] == 0.5
    assert result["threshold_source"] == (
        "default 0.5 because validation did not contain both classes"
    )
    assert result["validation_f1"] is None
    assert result["val_rows"] == 0
    assert result["val_attack_rate"] is None
    forest = result["isolation_forest"]
    assert forest["status"] == "fit"
    assert forest["threshold_source"] == (
        "median benign anomaly score because validation lacked both classes"
    )


def test_single_class_test_omits_roc_auc():
    fit = flow_matrix([0] * 25 + [1] * 25, start=0)
    validation = flow_matrix([0] * 10 + [1] * 10, start=500)
    test = flow_matrix([0] * 12, start=1_000)
    result = train_and_evaluate(fit, validation, test, seed=0, max_if_rows=25)
    assert result["roc_auc"] is None
    assert result["roc"]["fpr"] == []
    assert result["pr"]["precision"] == []
    assert result["isolation_forest"]["roc_auc"] is None
    assert result["isolation_forest"]["roc"]["fpr"] == []
    assert result["test_rows"] == 12


def test_isolation_forest_skips_a_tiny_benign_slice():
    fit = flow_matrix([0] * 10 + [1] * 10, start=0)
    validation = flow_matrix([0] * 6 + [1] * 6, start=100)
    test = flow_matrix([0] * 6 + [1] * 6, start=200)
    result = train_and_evaluate(fit, validation, test, seed=0, max_if_rows=10)
    assert result["isolation_forest"] == {
        "algorithm": "IsolationForest",
        "status": "skipped",
        "reason": "fewer than 20 benign fitting flows",
    }


def test_train_and_evaluate_rejects_unusable_frames():
    fit = flow_matrix([0] * 5 + [1] * 5, start=0)
    test = flow_matrix([0, 1], start=50)
    with pytest.raises(ValueError, match="non-empty"):
        train_and_evaluate(fit.iloc[0:0], fit, test)
    with pytest.raises(ValueError, match="single class"):
        train_and_evaluate(flow_matrix([0] * 8, start=0), fit, test)
    with pytest.raises(ValueError, match="non-empty"):
        train_and_evaluate(fit, fit, test.iloc[0:0])
    missing = fit.drop(columns=["dur"])
    with pytest.raises(ValueError, match="dur"):
        train_and_evaluate(missing, fit, test)
