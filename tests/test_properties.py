"""Property checks for the pure metric, encoding, and checksum helpers."""

from __future__ import annotations

import hashlib
import math
import tempfile
from pathlib import Path

import numpy as np
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from sklearn.metrics import f1_score

from groundline.download import md5_file
from groundline.model import _prepare, best_f1_threshold
from groundline.report import _jsonable
from groundline.rules import prf_from_counts
from groundline.schema import MODEL_FEATURES
from tests.frames import flow_matrix


@given(
    tp=st.integers(min_value=0, max_value=5_000),
    fp=st.integers(min_value=0, max_value=5_000),
    fn=st.integers(min_value=0, max_value=5_000),
)
def test_prf_matches_its_definitions(tp, fp, fn):
    result = prf_from_counts(tp, fp, fn)
    assert result["tp"] == tp
    assert result["fp"] == fp
    assert result["fn"] == fn
    assert result["flagged_flows"] == tp + fp
    assert result["positive_flows"] == tp + fn
    if tp + fp == 0:
        assert result["precision"] is None
    else:
        assert result["precision"] == pytest.approx(tp / (tp + fp))
    if tp + fn == 0:
        assert result["recall"] is None
    else:
        assert result["recall"] == pytest.approx(tp / (tp + fn))
    precision, recall = result["precision"], result["recall"]
    if precision is None or recall is None:
        assert result["f1"] is None
    elif precision + recall == 0:
        assert result["f1"] == 0
    else:
        assert result["f1"] == pytest.approx(2 * precision * recall / (precision + recall))


@settings(max_examples=40, deadline=None)
@given(data=st.data())
def test_best_f1_threshold_is_optimal_on_its_grid(data):
    size = data.draw(st.integers(min_value=2, max_value=24))
    scores = np.array(
        data.draw(
            st.lists(
                st.floats(
                    min_value=0,
                    max_value=1,
                    allow_nan=False,
                    allow_infinity=False,
                    width=32,
                ),
                min_size=size,
                max_size=size,
            )
        )
    )
    labels = np.array(data.draw(st.lists(st.integers(0, 1), min_size=size, max_size=size)))
    threshold, f1 = best_f1_threshold(labels, scores)
    if len(np.unique(labels)) < 2:
        assert threshold == 0.5
        assert f1 is None
        return
    candidates = np.unique(np.quantile(scores, np.linspace(0.01, 0.99, 99)))
    scored = [
        (float(candidate), float(f1_score(labels, scores >= candidate, zero_division=0)))
        for candidate in candidates
    ]
    best = max(value for _, value in scored)
    assert f1 == pytest.approx(best)
    winners = [candidate for candidate, value in scored if value == best]
    assert threshold == pytest.approx(min(winners))


@given(value=st.floats(allow_nan=True, allow_infinity=True, width=64))
def test_jsonable_drops_non_finite_floats(value):
    result = _jsonable(value)
    if math.isnan(value) or math.isinf(value):
        assert result is None
    else:
        assert result == value


@given(payload=st.binary(max_size=32_000))
def test_md5_file_matches_hashlib(payload):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "blob"
        path.write_bytes(payload)
        assert md5_file(path) == hashlib.md5(payload).hexdigest()


@given(
    size=st.integers(min_value=2, max_value=8),
    noise=st.lists(st.integers(min_value=0, max_value=10_000), min_size=8, max_size=8),
)
def test_prepare_drops_columns_outside_the_model_list(size, noise):
    frame = flow_matrix([index % 2 for index in range(size)], start=0, separable=False)
    frame["sttl"] = noise[:size]
    frame["ct_srv_src"] = noise[:size]
    frame["note"] = [f"row-{index}" for index in range(size)]
    matrix, labels = _prepare(frame)
    assert list(matrix.columns) == list(MODEL_FEATURES)
    assert len(labels) == size
    assert "sttl" not in matrix.columns
    assert "note" not in matrix.columns
