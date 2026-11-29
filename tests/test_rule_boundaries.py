"""Positive, negative, and boundary cases for each detection rule."""

from __future__ import annotations

import tempfile
from datetime import datetime
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pyspark.sql.types import LongType, StringType, StructField, StructType, TimestampType

from groundline.features import normalize
from groundline.ingest import read_raw
from groundline.rules import RuleThresholds, detection_rules, score_rules, with_window
from tests.raw_csv import raw_line, write_csv

WINDOW = datetime(2015, 1, 22, 11, 50, 0)


def _alerts(spark, lines: list[str], thresholds: RuleThresholds | None = None):
    thresholds = thresholds or RuleThresholds()
    with tempfile.TemporaryDirectory() as tmp:
        path = write_csv(Path(tmp) / "flows.csv", lines)
        frame = with_window(normalize(read_raw(spark, [path])), thresholds.window)
        return detection_rules(frame, thresholds).collect()


def _for(alerts, rule_id: str, src_ip: str):
    return [row for row in alerts if row["rule_id"] == rule_id and row["src_ip"] == src_ip]


def _ports(
    src: str,
    n: int,
    *,
    label: str = "1",
    stime: str = "1000",
    port0: int = 2000,
) -> list[str]:
    return [
        raw_line(
            srcip=src,
            dstip="10.2.0.1",
            sport=str(30000 + port0 + index),
            dsport=str(port0 + index),
            stime=stime,
            ltime=stime,
            label=label,
            attack_cat="Reconnaissance" if label == "1" else "",
            service="-",
        )
        for index in range(n)
    ]


def _hosts(src: str, n: int, *, flows: int | None = None) -> list[str]:
    total = flows if flows is not None else n
    return [
        raw_line(
            srcip=src,
            dstip=f"10.3.0.{(index % n) + 1}",
            sport=str(40000 + index),
            dsport="80",
            stime="1000",
            ltime="1000",
            label="1",
            attack_cat="Reconnaissance",
            service="http",
        )
        for index in range(total)
    ]


def _auth(
    src: str,
    n: int,
    *,
    label: str = "1",
    port: str = "22",
    service: str = "ssh",
) -> list[str]:
    return [
        raw_line(
            srcip=src,
            dstip="10.4.0.1",
            sport=str(50000 + index),
            dsport=port,
            service=service,
            stime="1000",
            ltime="1000",
            label=label,
            attack_cat="Exploits" if label == "1" else "",
        )
        for index in range(n)
    ]


def test_vertical_scan_boundaries_and_severity(spark):
    lines: list[str] = []
    lines += _ports("10.9.0.19", 19)
    lines += _ports("10.9.0.20", 20)
    lines += _ports("10.9.0.59", 59)
    lines += _ports("10.9.0.60", 60)
    lines += _ports("10.9.0.21", 20, label="0")
    alerts = _alerts(spark, lines)

    assert _for(alerts, "vertical_port_scan", "10.9.0.19") == []

    exact = _for(alerts, "vertical_port_scan", "10.9.0.20")
    assert len(exact) == 1
    assert exact[0]["severity"] == "medium"
    assert int(exact[0]["distinct_ports"]) == 20
    assert int(exact[0]["labeled_attack_flows"]) == 20
    assert exact[0]["mitre_id"] == "T1046"
    assert exact[0]["evidence"].startswith("20 distinct destination ports")
    assert len(exact[0]["alert_id"]) == 64

    assert _for(alerts, "vertical_port_scan", "10.9.0.59")[0]["severity"] == "medium"
    high = _for(alerts, "vertical_port_scan", "10.9.0.60")
    assert len(high) == 1
    assert high[0]["severity"] == "high"
    assert int(high[0]["distinct_ports"]) == 60

    benign = _for(alerts, "vertical_port_scan", "10.9.0.21")
    assert len(benign) == 1
    assert int(benign[0]["labeled_attack_flows"]) == 0
    assert benign[0]["severity"] == "medium"

    for src in ("10.9.0.19", "10.9.0.20", "10.9.0.59", "10.9.0.60", "10.9.0.21"):
        assert _for(alerts, "horizontal_port_scan", src) == []
        assert _for(alerts, "brute_force_auth", src) == []


def test_horizontal_scan_boundaries_and_severity(spark):
    lines: list[str] = []
    lines += _hosts("10.8.0.14", 14)
    lines += _hosts("10.8.0.15", 15)
    lines += _hosts("10.8.0.44", 44)
    lines += _hosts("10.8.0.45", 45)
    alerts = _alerts(spark, lines)

    assert _for(alerts, "horizontal_port_scan", "10.8.0.14") == []
    exact = _for(alerts, "horizontal_port_scan", "10.8.0.15")
    assert len(exact) == 1
    assert exact[0]["severity"] == "medium"
    assert int(exact[0]["distinct_dst_ips"]) == 15
    assert int(exact[0]["dst_port"]) == 80
    assert exact[0]["dst_ip"] is None
    assert exact[0]["mitre_id"] == "T1046"
    assert exact[0]["evidence"].startswith("15 distinct destinations on port 80")

    assert _for(alerts, "horizontal_port_scan", "10.8.0.44")[0]["severity"] == "medium"
    high = _for(alerts, "horizontal_port_scan", "10.8.0.45")
    assert high[0]["severity"] == "high"
    assert int(high[0]["distinct_dst_ips"]) == 45

    for src in ("10.8.0.14", "10.8.0.15", "10.8.0.44", "10.8.0.45"):
        assert _for(alerts, "vertical_port_scan", src) == []
        assert _for(alerts, "brute_force_auth", src) == []


def test_auth_burst_boundaries_and_severity(spark):
    lines: list[str] = []
    lines += _auth("10.7.0.9", 9, label="1")
    lines += _auth("10.7.0.10", 10, label="0")
    lines += _auth("10.7.0.29", 29, label="1")
    lines += _auth("10.7.0.30", 30, label="1")
    lines += _auth("10.7.0.80", 10, label="1", port="80", service="http")
    lines += _auth("10.7.0.11", 9, label="1")
    lines += _auth("10.7.0.11", 5, label="1", port="80", service="http")
    lines += _auth("10.7.1.10", 10, label="1")
    lines += _auth("10.7.1.10", 3, label="0", port="80", service="http")
    lines += _auth("10.7.0.21", 10, label="1", port="80", service="ftp")
    alerts = _alerts(spark, lines)

    assert _for(alerts, "brute_force_auth", "10.7.0.9") == []
    assert _for(alerts, "brute_force_auth", "10.7.0.80") == []
    assert _for(alerts, "brute_force_auth", "10.7.0.11") == []

    quiet = _for(alerts, "brute_force_auth", "10.7.0.10")
    assert len(quiet) == 1
    assert quiet[0]["severity"] == "medium"
    assert int(quiet[0]["flow_count"]) == 10
    assert int(quiet[0]["labeled_attack_flows"]) == 0
    assert quiet[0]["mitre_id"] == "T1110.001"
    assert int(quiet[0]["dst_port"]) == 22

    assert _for(alerts, "brute_force_auth", "10.7.0.29")[0]["severity"] == "medium"
    loud = _for(alerts, "brute_force_auth", "10.7.0.30")
    assert loud[0]["severity"] == "high"
    assert int(loud[0]["flow_count"]) == 30
    assert int(loud[0]["labeled_attack_flows"]) == 30

    mixed = _for(alerts, "brute_force_auth", "10.7.1.10")
    assert len(mixed) == 1
    assert int(mixed[0]["flow_count"]) == 10
    assert int(mixed[0]["dst_port"]) == 22

    ftp = _for(alerts, "brute_force_auth", "10.7.0.21")
    assert len(ftp) == 1
    assert int(ftp[0]["flow_count"]) == 10
    assert int(ftp[0]["dst_port"]) == 80
    assert ftp[0]["evidence"].startswith("10 flows to an authentication")


def test_repeated_values_do_not_inflate_distinct_counts(spark):
    lines: list[str] = []
    lines += [
        raw_line(
            srcip="10.6.0.1",
            dstip="10.2.0.1",
            sport=str(32000 + index),
            dsport="80",
            stime="1000",
            label="1",
            attack_cat="Reconnaissance",
        )
        for index in range(25)
    ]
    lines += _hosts("10.6.0.2", 14, flows=20)
    lines += _hosts("10.6.0.3", 15, flows=15)
    lines += [
        raw_line(srcip="10.6.0.4", dsport="", sport=str(33000 + index), stime="1000")
        for index in range(25)
    ]
    alerts = _alerts(spark, lines)

    assert _for(alerts, "vertical_port_scan", "10.6.0.1") == []
    assert _for(alerts, "horizontal_port_scan", "10.6.0.2") == []
    assert len(_for(alerts, "horizontal_port_scan", "10.6.0.3")) == 1
    assert _for(alerts, "vertical_port_scan", "10.6.0.4") == []
    assert _for(alerts, "horizontal_port_scan", "10.6.0.4") == []


def test_windows_split_on_the_epoch_minute_boundary(spark):
    def _batch(src: str, stime: str, port0: int) -> list[str]:
        return _ports(src, 4, stime=stime, port0=port0)

    lines: list[str] = []
    lines += _batch("10.5.0.1", "0", 1)
    lines += _batch("10.5.0.1", "59", 5)
    lines += _batch("10.5.0.2", "0", 1)
    lines += _batch("10.5.0.2", "60", 5)
    wide = RuleThresholds(vertical_min_ports=8, horizontal_min_hosts=100, brute_min_flows=100)
    alerts = _alerts(spark, lines, wide)
    same_minute = _for(alerts, "vertical_port_scan", "10.5.0.1")
    assert len(same_minute) == 1
    assert int(same_minute[0]["distinct_ports"]) == 8
    assert _for(alerts, "vertical_port_scan", "10.5.0.2") == []

    narrow = RuleThresholds(vertical_min_ports=4, horizontal_min_hosts=100, brute_min_flows=100)
    split = _alerts(spark, lines, narrow)
    halves = _for(split, "vertical_port_scan", "10.5.0.2")
    assert len(halves) == 2
    assert {int(row["distinct_ports"]) for row in halves} == {4}


def test_alert_id_is_stable(spark):
    lines = _ports("10.9.0.20", 20)
    first = _for(_alerts(spark, lines), "vertical_port_scan", "10.9.0.20")
    second = _for(_alerts(spark, lines), "vertical_port_scan", "10.9.0.20")
    assert first[0]["alert_id"] == second[0]["alert_id"]
    int(first[0]["alert_id"], 16)


def test_score_rules_matches_a_hand_computed_confusion_matrix(spark):
    # Eleven flows, one window. Alerts cover three of the groups.
    # Vertical keys (S1, D1): two attacks and one benign -> tp 2, fp 1.
    # The other five attacks are vertical false negatives -> fn 5.
    # precision 2/3, recall 2/7, f1 = 2 * (2/3) * (2/7) / ((2/3) + (2/7)) = 0.4.
    # Horizontal keys (S2, port 80): one attack and one benign -> tp 1, fp 1, fn 6.
    # precision 1/2, recall 1/7, f1 = 2/9.
    # Brute keys (S3, D6): the auth attack and the non-auth sibling -> tp 1, fp 1, fn 6.
    # Any-rule: attacks flagged 4, benign flagged 3, attacks missed 3 -> 4/7.
    rows = [
        ("S1", "D1", 1, 1, 0, 0, "Reconnaissance"),
        ("S1", "D1", 2, 1, 0, 0, "Reconnaissance"),
        ("S1", "D1", 3, 0, 0, 0, "Normal"),
        ("S1", "D2", 4, 1, 0, 0, "Reconnaissance"),
        ("S2", "D3", 80, 1, 0, 0, "Reconnaissance"),
        ("S2", "D4", 80, 0, 0, 0, "Normal"),
        ("S2", "D5", 81, 1, 0, 0, "Generic"),
        ("S3", "D6", 22, 1, 1, 0, "Exploits"),
        ("S3", "D6", 80, 0, 0, 0, "Normal"),
        ("S3", "D7", 22, 1, 1, 0, "Exploits"),
        ("S4", "D8", 21, 0, 0, 1, "Normal"),
    ]
    flow_schema = StructType(
        [
            StructField("src_ip", StringType()),
            StructField("dst_ip", StringType()),
            StructField("dst_port", LongType()),
            StructField("window_start", TimestampType()),
            StructField("is_attack", LongType()),
            StructField("is_auth_port", LongType()),
            StructField("is_auth_service", LongType()),
            StructField("attack_category", StringType()),
        ]
    )
    alert_schema = StructType(
        [
            StructField("rule_id", StringType()),
            StructField("src_ip", StringType()),
            StructField("dst_ip", StringType()),
            StructField("dst_port", LongType()),
            StructField("window_start", TimestampType()),
        ]
    )
    flow_rows = [
        (src, dst, port, WINDOW, attack, auth_port, auth_svc, cat)
        for src, dst, port, attack, auth_port, auth_svc, cat in rows
    ]
    flows = spark.createDataFrame(flow_rows, flow_schema)
    alerts = spark.createDataFrame(
        [
            ("vertical_port_scan", "S1", "D1", None, WINDOW),
            ("horizontal_port_scan", "S2", None, 80, WINDOW),
            ("brute_force_auth", "S3", "D6", 22, WINDOW),
        ],
        alert_schema,
    )
    scored = score_rules(flows, alerts)
    vertical = scored["per_rule"]["vertical_port_scan"]
    horizontal = scored["per_rule"]["horizontal_port_scan"]
    brute = scored["per_rule"]["brute_force_auth"]
    any_rule = scored["per_rule"]["any"]

    assert (vertical["tp"], vertical["fp"], vertical["fn"]) == (2, 1, 5)
    assert vertical["precision"] == pytest.approx(2 / 3)
    assert vertical["recall"] == pytest.approx(2 / 7)
    assert vertical["f1"] == pytest.approx(0.4)

    assert (horizontal["tp"], horizontal["fp"], horizontal["fn"]) == (1, 1, 6)
    assert horizontal["precision"] == pytest.approx(0.5)
    assert horizontal["recall"] == pytest.approx(1 / 7)
    assert horizontal["f1"] == pytest.approx(2 / 9)

    assert (brute["tp"], brute["fp"], brute["fn"]) == (1, 1, 6)
    assert brute["precision"] == pytest.approx(0.5)
    assert brute["f1"] == pytest.approx(2 / 9)

    assert (any_rule["tp"], any_rule["fp"], any_rule["fn"]) == (4, 3, 3)
    assert any_rule["precision"] == pytest.approx(4 / 7)
    assert any_rule["recall"] == pytest.approx(4 / 7)
    assert any_rule["f1"] == pytest.approx(4 / 7)
    assert any_rule["flagged_flows"] == 7
    assert any_rule["positive_flows"] == 7

    recon = scored["reconnaissance"]
    assert recon["flows"] == 4
    assert recon["vertical_recall"] == pytest.approx(0.5)
    assert recon["horizontal_recall"] == pytest.approx(0.25)
    assert recon["either_scan_recall"] == pytest.approx(0.75)
    assert scored["auth_attack_flows"] == 2
    assert scored["brute_force_recall_on_auth_attacks"] == pytest.approx(0.5)
    assert scored["alert_counts"] == {
        "vertical_port_scan": 1,
        "horizontal_port_scan": 1,
        "brute_force_auth": 1,
    }
    assert scored["alert_rows"] == 3
    assert scored["flows"] == 11


def test_score_rules_with_no_alerts_has_undefined_precision(spark):
    flow_schema = StructType(
        [
            StructField("src_ip", StringType()),
            StructField("dst_ip", StringType()),
            StructField("dst_port", LongType()),
            StructField("window_start", TimestampType()),
            StructField("is_attack", LongType()),
            StructField("is_auth_port", LongType()),
            StructField("is_auth_service", LongType()),
            StructField("attack_category", StringType()),
        ]
    )
    alert_schema = StructType(
        [
            StructField("rule_id", StringType()),
            StructField("src_ip", StringType()),
            StructField("dst_ip", StringType()),
            StructField("dst_port", LongType()),
            StructField("window_start", TimestampType()),
        ]
    )
    flows = spark.createDataFrame(
        [
            ("S", "D", 80, WINDOW, 1, 0, 0, "Generic"),
            ("S", "D", 81, WINDOW, 1, 0, 0, "Reconnaissance"),
            ("S", "D", 82, WINDOW, 0, 0, 0, "Normal"),
        ],
        flow_schema,
    )
    alerts = spark.createDataFrame([], alert_schema)
    scored = score_rules(flows, alerts)
    for rule_id in ("vertical_port_scan", "horizontal_port_scan", "brute_force_auth", "any"):
        row = scored["per_rule"][rule_id]
        assert row["tp"] == 0
        assert row["fp"] == 0
        assert row["fn"] == 2
        assert row["precision"] is None
        assert row["recall"] == 0
        assert row["f1"] is None
    assert scored["alert_counts"] == {}
    assert scored["alert_rows"] == 0
    assert scored["reconnaissance"]["either_scan_recall"] == 0


@settings(max_examples=12, deadline=None)
@given(
    kind=st.sampled_from(["vertical", "horizontal", "brute"]),
    count=st.integers(min_value=0, max_value=8),
    threshold=st.integers(min_value=1, max_value=8),
)
def test_rule_fires_only_at_or_above_its_threshold(spark, kind, count, threshold):
    if kind == "vertical":
        lines = _ports("10.1.0.1", count)
        thresholds = RuleThresholds(
            vertical_min_ports=threshold,
            horizontal_min_hosts=10_000,
            brute_min_flows=10_000,
        )
        rule_id = "vertical_port_scan"
    elif kind == "horizontal":
        lines = _hosts("10.1.0.1", count) if count else []
        thresholds = RuleThresholds(
            vertical_min_ports=10_000,
            horizontal_min_hosts=threshold,
            brute_min_flows=10_000,
        )
        rule_id = "horizontal_port_scan"
    else:
        lines = _auth("10.1.0.1", count, label="0")
        thresholds = RuleThresholds(
            vertical_min_ports=10_000,
            horizontal_min_hosts=10_000,
            brute_min_flows=threshold,
        )
        rule_id = "brute_force_auth"

    found = [row for row in _alerts(spark, lines, thresholds) if row["rule_id"] == rule_id]
    if count >= threshold:
        assert len(found) == 1
        expected = "high" if count >= threshold * 3 else "medium"
        assert found[0]["severity"] == expected
    else:
        assert found == []
