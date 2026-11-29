"""Ingest: malformed rows, casts, and the date partition."""

from __future__ import annotations

import math
from pathlib import Path

import pytest
from pyspark.sql import functions as F

from groundline.features import CURATED_WRITE_COLUMNS, normalize
from groundline.ingest import ingest, read_raw
from groundline.schema import RAW_COLUMNS, REQUIRED_CURATED_COLUMNS
from tests.conftest import FIXTURE
from tests.fixtures.build_fixture import T0
from tests.raw_csv import raw_line, write_csv


def test_ingest_rejects_an_empty_file_list(spark, tmp_path: Path):
    with pytest.raises(ValueError, match="no input files"):
        ingest(spark, [], tmp_path / "out")


def test_ingest_counts_corrupt_and_dropped_rows(spark, tmp_path: Path):
    path = write_csv(
        tmp_path / "mixed.csv",
        [
            raw_line(srcip="10.9.0.1", sbytes=" 400 ", label="0"),
            "this,is,bad",
            ",".join(["overflow"] * (len(RAW_COLUMNS) + 2)),
            raw_line(srcip="10.9.0.2", label="2"),
            raw_line(srcip="   ", label="0"),
            raw_line(srcip="10.9.0.3", stime="not-a-time"),
        ],
    )
    frame, stats = ingest(spark, [path], tmp_path / "curated")
    assert stats["rows_read"] == 6
    assert stats["rows_corrupt"] == 2
    assert stats["rows"] == 1
    assert stats["rows_dropped"] == 5
    assert stats["attacks"] == 0
    assert stats["benign"] == 1
    assert stats["attack_rate"] == 0
    assert stats["bytes_on_disk"] == path.stat().st_size
    assert stats["input_files"] == ["mixed.csv"]
    assert stats["partitioned_by"] == "event_date"
    assert stats["categories"] == [{"attack_category": "Normal", "flows": 1}]
    kept = frame.collect()
    assert len(kept) == 1
    assert kept[0]["src_ip"] == "10.9.0.1"
    assert kept[0]["sbytes"] == 400
    assert list(tmp_path.joinpath("curated").glob("event_date=2015-01-22"))


def test_ingest_attributes_rows_to_each_source_file(spark, tmp_path: Path):
    first = write_csv(
        tmp_path / "a.csv",
        [raw_line(srcip="10.1.0.1", label="0"), raw_line(srcip="10.1.0.2", label="0")],
    )
    second = write_csv(
        tmp_path / "b.csv",
        [raw_line(srcip="10.1.0.3", label="1", attack_cat="Generic")],
    )
    _frame, stats = ingest(spark, [first, second], tmp_path / "curated")
    assert stats["rows"] == 3
    assert stats["attacks"] == 1
    assert stats["attack_rate"] == pytest.approx(1 / 3)
    assert stats["bytes_on_disk"] == first.stat().st_size + second.stat().st_size
    assert stats["by_file"] == [
        {"source_file": "a.csv", "flows": 2},
        {"source_file": "b.csv", "flows": 1},
    ]
    assert stats["src_ips"] == 3
    assert stats["dst_ips"] == 1


def test_fixture_population_matches_the_hand_count(curated):
    frame, stats, output = curated
    # build_fixture writes 165 lines: 2 corrupt, 1 illegal label, 162 kept.
    # Attacks: backdoor 1, scan 30, horizontal 20, ftp 12, ssh 12, generic 40.
    assert stats["rows_read"] == 165
    assert stats["rows_corrupt"] == 2
    assert stats["rows"] == 162
    assert stats["rows_dropped"] == 3
    assert stats["attacks"] == 115
    assert stats["benign"] == 47
    assert stats["attack_rate"] == pytest.approx(115 / 162)
    assert stats["min_stime"] == T0
    assert stats["max_stime"] == T0 + 3901
    assert stats["src_ips"] == 88
    assert stats["dst_ips"] == 24
    assert stats["bytes_on_disk"] == FIXTURE.stat().st_size
    counts = {row["attack_category"]: row["flows"] for row in stats["categories"]}
    assert counts == {
        "Reconnaissance": 50,
        "Normal": 47,
        "Generic": 40,
        "Fuzzers": 12,
        "Exploits": 12,
        "Backdoor": 1,
    }
    assert list(output.glob("event_date=2015-01-22"))
    assert frame.filter(F.col("event_date") != F.lit("2015-01-22")).count() == 0
    assert set(REQUIRED_CURATED_COLUMNS) <= set(frame.columns)
    assert set(CURATED_WRITE_COLUMNS) <= set(frame.columns)
    assert frame.filter(F.col("source_file") != FIXTURE.name).count() == 0


def test_timestamp_and_hour_follow_utc(spark, tmp_path: Path):
    path = write_csv(tmp_path / "when.csv", [raw_line(stime="0", ltime="0")])
    row = normalize(read_raw(spark, [path])).collect()[0]
    assert row["event_ts"].strftime("%Y-%m-%d %H:%M:%S") == "1970-01-01 00:00:00"
    assert row["event_date"].isoformat() == "1970-01-01"
    assert row["hour"] == 0

    path = write_csv(tmp_path / "later.csv", [raw_line()])
    row = normalize(read_raw(spark, [path])).collect()[0]
    assert row["event_ts"].strftime("%Y-%m-%d %H:%M:%S") == "2015-01-22 11:50:14"
    assert row["event_date"].isoformat() == "2015-01-22"
    assert row["hour"] == 11


def test_bad_timestamps_and_identities_are_dropped(spark, tmp_path: Path):
    path = write_csv(
        tmp_path / "drop.csv",
        [
            raw_line(srcip="10.0.0.1", label="0"),
            raw_line(srcip="", label="0"),
            raw_line(srcip="   ", label="0"),
            raw_line(srcip="10.0.0.4", stime=""),
            raw_line(srcip="10.0.0.5", stime="1.421927414E9"),
            raw_line(srcip="10.0.0.6", label=""),
            raw_line(srcip="10.0.0.7", label="-1"),
            raw_line(srcip="10.0.0.8", label="1.5"),
        ],
    )
    rows = {row["src_ip"]: row for row in normalize(read_raw(spark, [path])).collect()}
    # "1.5" casts to long 1, so the row is kept. Blank, signed, and non-numeric labels are not.
    assert set(rows) == {"10.0.0.1", "10.0.0.8"}
    assert int(rows["10.0.0.8"]["label"]) == 1


def test_numeric_tokens_and_hand_computed_ratios(spark, tmp_path: Path):
    path = write_csv(
        tmp_path / "numbers.csv",
        [
            raw_line(srcip="10.0.0.1", sbytes="400", dbytes="800", spkts="6", dpkts="5", dur="1.0"),
            raw_line(srcip="10.0.0.2", dur="Infinity"),
            raw_line(srcip="10.0.0.3", dur="+inf", sbytes="NaN", dbytes="null"),
            raw_line(srcip="10.0.0.4", dur="none", sbytes="", dbytes="None", spkts="", dpkts=""),
            raw_line(srcip="10.0.0.5", dur="-2.5", sbytes="-5", dbytes="0"),
            raw_line(srcip="10.0.0.6", dur="1e2", sbytes="1e2"),
            raw_line(srcip="10.0.0.7", label="1.0", attack_cat=""),
            raw_line(srcip="10.0.0.8", label="01", attack_cat=""),
        ],
    )
    rows = {row["src_ip"]: row for row in normalize(read_raw(spark, [path])).collect()}

    good = rows["10.0.0.1"]
    assert good["byte_ratio"] == pytest.approx(400 / (400 + 800 + 1))
    assert good["pkt_ratio"] == pytest.approx(6 / (6 + 5 + 1))
    assert good["log_sbytes"] == pytest.approx(math.log1p(400))
    assert good["log_dbytes"] == pytest.approx(math.log1p(800))
    assert good["log_dur"] == pytest.approx(math.log1p(1.0))

    for src in ("10.0.0.2", "10.0.0.3", "10.0.0.4"):
        assert rows[src]["dur"] is None
    assert rows["10.0.0.3"]["sbytes"] is None
    assert rows["10.0.0.3"]["dbytes"] is None
    # greatest() skips nulls, so a missing measure floors at log1p(0) rather than staying null.
    assert rows["10.0.0.4"]["log_dur"] == 0
    assert rows["10.0.0.4"]["log_sbytes"] == 0
    assert rows["10.0.0.4"]["log_dbytes"] == 0
    assert rows["10.0.0.4"]["byte_ratio"] is None
    assert rows["10.0.0.4"]["pkt_ratio"] is None

    negative = rows["10.0.0.5"]
    assert negative["dur"] == pytest.approx(-2.5)
    assert negative["log_dur"] == 0
    assert negative["log_sbytes"] == 0
    assert negative["byte_ratio"] == pytest.approx(-5 / (-5 + 0 + 1))

    scientific = rows["10.0.0.6"]
    assert scientific["dur"] == pytest.approx(100)
    assert scientific["sbytes"] is None
    assert scientific["log_dur"] == pytest.approx(math.log1p(100))

    assert int(rows["10.0.0.7"]["label"]) == 1
    assert rows["10.0.0.7"]["attack_category"] == "Unspecified"
    assert int(rows["10.0.0.8"]["label"]) == 1
