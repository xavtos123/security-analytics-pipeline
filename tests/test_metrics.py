"""Metric helpers against counts computed by hand, and a frozen threshold."""

from __future__ import annotations

import numpy as np
import pytest

from groundline.model import _binary_metrics, _downsample, _examples, best_f1_threshold
from groundline.rules import prf_from_counts


def test_prf_hand_values():
    balanced = prf_from_counts(8, 2, 2)
    assert balanced["precision"] == pytest.approx(0.8)
    assert balanced["recall"] == pytest.approx(0.8)
    assert balanced["f1"] == pytest.approx(0.8)
    assert balanced["flagged_flows"] == 10
    assert balanced["positive_flows"] == 10

    perfect_precision = prf_from_counts(3, 0, 1)
    assert perfect_precision["precision"] == 1
    assert perfect_precision["recall"] == pytest.approx(0.75)
    assert perfect_precision["f1"] == pytest.approx(6 / 7)

    no_flags = prf_from_counts(0, 0, 4)
    assert no_flags["precision"] is None
    assert no_flags["recall"] == 0
    assert no_flags["f1"] is None

    no_positives = prf_from_counts(0, 4, 0)
    assert no_positives["precision"] == 0
    assert no_positives["recall"] is None
    assert no_positives["f1"] is None

    both_zero = prf_from_counts(0, 3, 5)
    assert both_zero["precision"] == 0
    assert both_zero["recall"] == 0
    assert both_zero["f1"] == 0

    assert prf_from_counts(0, 0, 0) == {
        "tp": 0,
        "fp": 0,
        "fn": 0,
        "flagged_flows": 0,
        "positive_flows": 0,
        "precision": None,
        "recall": None,
        "f1": None,
    }


def test_binary_metrics_match_a_hand_confusion_matrix():
    # scores >= 0.5 predict [0, 0, 1, 1, 1]
    # labels             [0, 0, 0, 1, 1]
    # tn 2, fp 1, fn 0, tp 2
    # precision 2/3, recall 1, f1 = 2 * (2/3) * 1 / ((2/3) + 1) = 0.8
    labels = np.array([0, 0, 0, 1, 1])
    scores = np.array([0.1, 0.4, 0.7, 0.6, 0.9])
    metrics = _binary_metrics(labels, scores, 0.5)
    assert metrics["threshold"] == 0.5
    assert metrics["confusion_matrix"] == [[2, 1], [0, 2]]
    assert (metrics["tn"], metrics["fp"], metrics["fn"], metrics["tp"]) == (2, 1, 0, 2)
    assert metrics["precision"] == pytest.approx(2 / 3)
    assert metrics["recall"] == pytest.approx(1)
    assert metrics["f1"] == pytest.approx(0.8)
    # Ranked pairs: 0.9 beats all three benign scores, 0.6 beats two of them.
    # AUC = 5/6. Average precision weights the two recall steps: 0.5 * 1 + 0.5 * (2/3).
    assert metrics["roc_auc"] == pytest.approx(5 / 6)
    assert metrics["average_precision"] == pytest.approx(5 / 6)


def test_binary_metrics_on_a_single_class_omit_ranking_scores():
    labels = np.array([0, 0, 0])
    scores = np.array([0.2, 0.4, 0.8])
    metrics = _binary_metrics(labels, scores, 0.5)
    assert metrics["confusion_matrix"] == [[2, 1], [0, 0]]
    assert metrics["roc_auc"] is None
    assert metrics["average_precision"] is None
    assert metrics["precision"] == 0
    assert metrics["recall"] == 0
    assert metrics["f1"] == 0


def test_best_f1_threshold_edge_cases():
    assert best_f1_threshold(np.array([]), np.array([])) == (0.5, None)
    assert best_f1_threshold(np.array([0, 0, 0]), np.array([0.1, 0.2, 0.3])) == (0.5, None)

    threshold, f1 = best_f1_threshold(np.array([0, 0, 1, 1]), np.array([0.1, 0.2, 0.8, 0.9]))
    assert f1 == 1
    assert 0.2 < threshold <= 0.8


def test_downsample_keeps_short_curves_and_caps_long_ones():
    short = np.array([0.0, 0.5, 1.0])
    assert _downsample(short) == [0.0, 0.5, 1.0]
    long = np.arange(1000, dtype=float)
    sampled = _downsample(long, limit=300)
    assert len(sampled) == 300
    assert sampled[0] == 0
    assert sampled[-1] == 999


def test_examples_format_timestamps_and_nulls():
    import pandas as pd

    frame = pd.DataFrame(
        {
            "src_ip": ["10.0.0.1", None],
            "dst_ip": ["10.0.0.2", None],
            "dst_port": [22, None],
            "stime": [1421927414, 1421927415],
            "attack_category": ["Exploits", None],
            "is_attack": [1, 0],
        }
    )
    records = _examples(frame, np.array([0.2, 0.9]), limit=2)
    assert records[0]["score"] == pytest.approx(0.9)
    assert records[0]["src_ip"] is None
    assert records[0]["dst_port"] is None
    assert records[0]["event_time_utc"] == "2015-01-22 11:50:15 UTC"
    assert records[1]["event_time_utc"] == "2015-01-22 11:50:14 UTC"
    assert records[1]["dst_port"] == 22
    assert records[1]["attack_category"] == "Exploits"
