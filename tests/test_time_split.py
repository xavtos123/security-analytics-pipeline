"""The time holdout: every flow is in one slice, and earlier slices stay earlier."""

from __future__ import annotations

import pandas as pd
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from groundline.pipeline import (
    _stratified_cap,
    assert_time_slices_do_not_overlap,
    split_flows,
)


def _split(
    spark,
    stimess: list[int],
    test_fraction: float = 0.2,
    validation_quantile: float = 0.85,
):
    frame = spark.createDataFrame([(int(value),) for value in stimess], ["stime"])
    return split_flows(frame, test_fraction, validation_quantile)


def test_split_of_a_fixed_series_matches_spark_percentiles(spark):
    # stime 1000..1029. Spark 3.5's exact percentile interpolates, so the cutoffs
    # fall between observations: test at 1023.2 and validation at 1019.55.
    fit, val, test, test_cutoff, val_cutoff = _split(spark, list(range(1000, 1030)))
    assert test_cutoff == pytest.approx(1023.2)
    assert val_cutoff == pytest.approx(1019.55)
    fit_times = sorted(row["stime"] for row in fit.select("stime").collect())
    val_times = sorted(row["stime"] for row in val.select("stime").collect())
    test_times = sorted(row["stime"] for row in test.select("stime").collect())
    assert fit_times == list(range(1000, 1020))
    assert val_times == list(range(1020, 1024))
    assert test_times == list(range(1024, 1030))
    assert fit_times[-1] < val_times[0] < val_times[-1] < test_times[0]


def test_identical_timestamps_cannot_form_a_training_slice(spark):
    with pytest.raises(RuntimeError, match="percentile"):
        _split(spark, [100, 100, 100, 100, 100])


def test_holding_out_every_row_leaves_no_training_slice(spark):
    with pytest.raises(RuntimeError, match="percentile"):
        _split(spark, list(range(1000, 1030)), test_fraction=1.0)


def test_overlap_guard_rejects_empty_and_overlapping_slices():
    fit = pd.DataFrame({"stime": [1, 2]})
    validation = pd.DataFrame({"stime": [3, 4]})
    test = pd.DataFrame({"stime": [5, 6]})
    assert_time_slices_do_not_overlap(fit, validation, test)
    assert_time_slices_do_not_overlap(fit, fit.iloc[0:0], test)

    with pytest.raises(RuntimeError, match="empty"):
        assert_time_slices_do_not_overlap(fit.iloc[0:0], validation, test)
    with pytest.raises(RuntimeError, match="empty"):
        assert_time_slices_do_not_overlap(fit, validation, test.iloc[0:0])
    with pytest.raises(RuntimeError, match="test slice"):
        assert_time_slices_do_not_overlap(fit, validation, pd.DataFrame({"stime": [2, 9]}))
    with pytest.raises(RuntimeError, match="validation slice"):
        assert_time_slices_do_not_overlap(fit, pd.DataFrame({"stime": [2, 4]}), test)


def test_stratified_cap_samples_only_above_the_limit(spark):
    frame = spark.createDataFrame([(index % 2,) for index in range(100)], ["is_attack"])
    _kept, total, sampled = _stratified_cap(frame, None, 42)
    assert (total, sampled) == (100, False)
    _kept, total, sampled = _stratified_cap(frame, 100, 42)
    assert (total, sampled) == (100, False)
    kept, total, sampled = _stratified_cap(frame, 40, 42)
    assert total == 100
    assert sampled is True
    assert 0 < kept.count() < 100


@settings(max_examples=6, deadline=None)
@given(
    stimess=st.lists(
        st.integers(min_value=1_420_000_000, max_value=1_430_000_000),
        min_size=30,
        max_size=40,
        unique=True,
    )
)
def test_every_flow_lands_in_exactly_one_slice(spark, stimess):
    fit, val, test, test_cutoff, val_cutoff = _split(spark, stimess)
    fit_times = {int(row["stime"]) for row in fit.select("stime").collect()}
    val_times = {int(row["stime"]) for row in val.select("stime").collect()}
    test_times = {int(row["stime"]) for row in test.select("stime").collect()}
    assert fit_times.isdisjoint(val_times)
    assert fit_times.isdisjoint(test_times)
    assert val_times.isdisjoint(test_times)
    assert fit_times | val_times | test_times == set(stimess)
    assert fit_times and val_times and test_times
    assert max(fit_times) < val_cutoff <= min(val_times)
    assert max(val_times) < test_cutoff <= min(test_times)
    assert max(fit_times) < min(test_times)
