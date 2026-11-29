from pyspark.sql import functions as F

from groundline.rules import RuleThresholds, detection_rules, prf_from_counts, with_window
from tests.fixtures.build_fixture import BENIGN_IP, FTP_IP, HORIZONTAL_IP, SCAN_IP, SSH_IP


def test_prf_counts():
    assert prf_from_counts(5, 5, 5)["precision"] == 0.5
    assert prf_from_counts(5, 5, 5)["recall"] == 0.5
    assert prf_from_counts(5, 5, 5)["f1"] == 0.5
    empty = prf_from_counts(0, 0, 10)
    assert empty["precision"] is None
    assert empty["recall"] == 0
    assert empty["f1"] is None
    assert prf_from_counts(0, 0, 0)["recall"] is None


def test_each_crafted_rule_fires_and_benign_does_not(spark, curated):
    _, _, output = curated
    flows = with_window(spark.read.parquet(str(output)), "60 seconds")
    alerts = detection_rules(flows, RuleThresholds())

    def _rows(rule_id: str, src_ip: str):
        return alerts.filter((F.col("rule_id") == rule_id) & (F.col("src_ip") == src_ip)).collect()

    vertical = _rows("vertical_port_scan", SCAN_IP)
    assert len(vertical) == 1
    assert int(vertical[0]["distinct_ports"]) == 30
    assert int(vertical[0]["labeled_attack_flows"]) == 30
    assert vertical[0]["severity"] == "medium"
    assert vertical[0]["mitre_id"] == "T1046"
    assert vertical[0]["evidence"]

    horizontal = _rows("horizontal_port_scan", HORIZONTAL_IP)
    assert len(horizontal) == 1
    assert int(horizontal[0]["distinct_dst_ips"]) == 20
    assert horizontal[0]["severity"] == "medium"
    assert horizontal[0]["mitre_id"] == "T1046"
    assert int(horizontal[0]["dst_port"]) == 80

    ftp = _rows("brute_force_auth", FTP_IP)
    assert len(ftp) == 1
    assert int(ftp[0]["flow_count"]) == 12
    assert ftp[0]["severity"] == "medium"
    assert ftp[0]["mitre_id"] == "T1110.001"

    ssh = _rows("brute_force_auth", SSH_IP)
    assert len(ssh) == 1
    assert int(ssh[0]["flow_count"]) == 12
    assert ssh[0]["severity"] == "medium"
    assert ssh[0]["mitre_id"] == "T1110.001"
    assert int(ssh[0]["dst_port"]) == 22

    assert alerts.filter(F.col("src_ip") == BENIGN_IP).count() == 0
    assert alerts.filter(F.col("src_ip") == SCAN_IP).filter(
        F.col("rule_id") == "brute_force_auth"
    ).count() == 0
    assert alerts.filter(F.col("src_ip") == FTP_IP).filter(
        F.col("rule_id") == "vertical_port_scan"
    ).count() == 0
