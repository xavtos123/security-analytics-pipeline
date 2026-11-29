"""Windowed rule detections for scans and authentication bursts.

Thresholds are fixed operational heuristics. They are not fit to labels.
``labeled_attack_flows`` is attached after the count so a reviewer can see
overlap with ground truth; it is not part of the firing condition.
"""

from __future__ import annotations

from dataclasses import dataclass

from pyspark.sql import DataFrame
from pyspark.sql import functions as F

from groundline.schema import AUTH_PORTS, AUTH_SERVICES


@dataclass(frozen=True)
class RuleThresholds:
    window: str = "60 seconds"
    vertical_min_ports: int = 20
    horizontal_min_hosts: int = 15
    brute_min_flows: int = 10


RULES = {
    "vertical_port_scan": {
        "name": "Vertical port scan",
        "mitre_id": "T1046",
        "mitre_name": "Network Service Discovery",
        "join_keys": ["src_ip", "dst_ip", "window_start"],
    },
    "horizontal_port_scan": {
        "name": "Horizontal port scan",
        "mitre_id": "T1046",
        "mitre_name": "Network Service Discovery",
        "join_keys": ["src_ip", "dst_port", "window_start"],
    },
    "brute_force_auth": {
        "name": "Authentication burst",
        "mitre_id": "T1110.001",
        "mitre_name": "Password Guessing",
        "join_keys": ["src_ip", "dst_ip", "window_start"],
    },
}


def prf_from_counts(tp: int, fp: int, fn: int) -> dict[str, float | int | None]:
    flagged = tp + fp
    positives = tp + fn
    precision = (tp / flagged) if flagged else None
    recall = (tp / positives) if positives else None
    if precision is None or recall is None:
        f1 = None
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return {
        "tp": int(tp),
        "fp": int(fp),
        "fn": int(fn),
        "flagged_flows": int(flagged),
        "positive_flows": int(positives),
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def with_window(flows: DataFrame, window: str) -> DataFrame:
    return (
        flows.withColumn("win", F.window(F.col("event_ts"), window))
        .withColumn("window_start", F.col("win.start"))
        .withColumn("window_end", F.col("win.end"))
        .drop("win")
    )


def _grouped(flows: DataFrame, keys: list[str]) -> DataFrame:
    return flows.groupBy(*keys).agg(
        F.count(F.lit(1)).alias("flow_count"),
        F.countDistinct("dst_port").alias("distinct_ports"),
        F.countDistinct("dst_ip").alias("distinct_dst_ips"),
        F.sum("is_attack").alias("labeled_attack_flows"),
        F.min("window_end").alias("window_end"),
        F.min("dst_port").alias("observed_dst_port"),
    )


def _alert_frame(
    grouped: DataFrame,
    rule_id: str,
    dst_ip_col: F.Column,
    dst_port_col: F.Column,
    severity: F.Column,
    evidence: F.Column,
) -> DataFrame:
    meta = RULES[rule_id]
    identity = F.sha2(
        F.concat_ws(
            "|",
            F.lit(rule_id),
            F.col("src_ip"),
            F.coalesce(dst_ip_col.cast("string"), F.lit("*")),
            F.coalesce(dst_port_col.cast("string"), F.lit("*")),
            F.col("window_start").cast("string"),
        ),
        256,
    )
    return grouped.select(
        identity.alias("alert_id"),
        F.lit(rule_id).alias("rule_id"),
        F.lit(meta["name"]).alias("rule_name"),
        severity.alias("severity"),
        F.col("src_ip"),
        dst_ip_col.alias("dst_ip"),
        dst_port_col.cast("long").alias("dst_port"),
        F.col("window_start"),
        F.col("window_end"),
        F.col("flow_count").cast("long").alias("flow_count"),
        F.col("distinct_ports").cast("long").alias("distinct_ports"),
        F.col("distinct_dst_ips").cast("long").alias("distinct_dst_ips"),
        F.col("labeled_attack_flows").cast("long").alias("labeled_attack_flows"),
        F.lit(meta["mitre_id"]).alias("mitre_id"),
        F.lit(meta["mitre_name"]).alias("mitre_name"),
        evidence.alias("evidence"),
    )


def detection_rules(flows: DataFrame, thresholds: RuleThresholds | None = None) -> DataFrame:
    """Return one alert per source and window that crosses a fixed threshold.

    ``flows`` must already carry ``window_start`` and ``window_end``.
    """
    cfg = thresholds or RuleThresholds()
    usable = flows.filter(F.col("src_ip").isNotNull() & F.col("window_start").isNotNull())

    vertical_keys = ["src_ip", "dst_ip", "window_start"]
    vertical = _grouped(
        usable.filter(F.col("dst_ip").isNotNull() & F.col("dst_port").isNotNull()),
        vertical_keys,
    ).filter(F.col("distinct_ports") >= cfg.vertical_min_ports)
    vertical_alerts = _alert_frame(
        vertical,
        "vertical_port_scan",
        F.col("dst_ip"),
        F.lit(None).cast("long"),
        F.when(F.col("distinct_ports") >= cfg.vertical_min_ports * 3, "high").otherwise("medium"),
        F.format_string(
            "%d distinct destination ports on one host in %s (%d flows)",
            F.col("distinct_ports"),
            F.lit(cfg.window),
            F.col("flow_count"),
        ),
    )

    horizontal_keys = ["src_ip", "dst_port", "window_start"]
    horizontal = _grouped(
        usable.filter(F.col("dst_port").isNotNull()),
        horizontal_keys,
    ).filter(F.col("distinct_dst_ips") >= cfg.horizontal_min_hosts)
    horizontal_alerts = _alert_frame(
        horizontal,
        "horizontal_port_scan",
        F.lit(None).cast("string"),
        F.col("dst_port"),
        F.when(F.col("distinct_dst_ips") >= cfg.horizontal_min_hosts * 3, "high").otherwise(
            "medium"
        ),
        F.format_string(
            "%d distinct destinations on port %d in %s (%d flows)",
            F.col("distinct_dst_ips"),
            F.col("dst_port"),
            F.lit(cfg.window),
            F.col("flow_count"),
        ),
    )

    auth = usable.filter(
        (F.col("is_auth_port") == 1) | (F.col("is_auth_service") == 1)
    ).filter(F.col("dst_ip").isNotNull())
    brute_keys = ["src_ip", "dst_ip", "window_start"]
    brute = _grouped(auth, brute_keys).filter(F.col("flow_count") >= cfg.brute_min_flows)
    brute_alerts = _alert_frame(
        brute,
        "brute_force_auth",
        F.col("dst_ip"),
        F.col("observed_dst_port"),
        F.when(F.col("flow_count") >= cfg.brute_min_flows * 3, "high").otherwise("medium"),
        F.format_string(
            "%d flows to an authentication port or service in %s (ports %s; services %s)",
            F.col("flow_count"),
            F.lit(cfg.window),
            F.lit(",".join(str(port) for port in sorted(AUTH_PORTS))),
            F.lit(",".join(sorted(AUTH_SERVICES))),
        ),
    )
    return vertical_alerts.unionByName(horizontal_alerts).unionByName(brute_alerts)


def _flag_column(flows: DataFrame, alerts: DataFrame, rule_id: str) -> DataFrame:
    keys = list(RULES[rule_id]["join_keys"])
    matched = (
        alerts.filter(F.col("rule_id") == rule_id)
        .select(*keys)
        .dropDuplicates()
        .withColumn(f"flag_{rule_id}", F.lit(1))
    )
    joined = flows.join(F.broadcast(matched), on=keys, how="left")
    return joined.withColumn(f"flag_{rule_id}", F.coalesce(F.col(f"flag_{rule_id}"), F.lit(0)))


def score_rules(flows: DataFrame, alerts: DataFrame) -> dict:
    """Flow-level precision, recall, and F1 of each rule against ``is_attack``."""
    flagged = flows
    for rule_id in RULES:
        flagged = _flag_column(flagged, alerts, rule_id)
    flag_names = [f"flag_{rule_id}" for rule_id in RULES]
    flagged = flagged.withColumn("flag_any", F.greatest(*[F.col(name) for name in flag_names]))

    agg_exprs = []
    for name in [*flag_names, "flag_any"]:
        agg_exprs.extend(
            [
                F.sum(
                    F.when((F.col(name) == 1) & (F.col("is_attack") == 1), 1).otherwise(0)
                ).alias(f"{name}_tp"),
                F.sum(
                    F.when((F.col(name) == 1) & (F.col("is_attack") == 0), 1).otherwise(0)
                ).alias(f"{name}_fp"),
                F.sum(
                    F.when((F.col(name) == 0) & (F.col("is_attack") == 1), 1).otherwise(0)
                ).alias(f"{name}_fn"),
            ]
        )
    auth_attack = (F.col("is_attack") == 1) & (
        (F.col("is_auth_port") == 1) | (F.col("is_auth_service") == 1)
    )
    recon = F.col("attack_category") == F.lit("Reconnaissance")
    agg_exprs.extend(
        [
            F.sum(F.when(recon, 1).otherwise(0)).alias("recon_flows"),
            F.sum(
                F.when(recon & (F.col("flag_vertical_port_scan") == 1), 1).otherwise(0)
            ).alias("recon_vertical"),
            F.sum(
                F.when(recon & (F.col("flag_horizontal_port_scan") == 1), 1).otherwise(0)
            ).alias("recon_horizontal"),
            F.sum(
                F.when(
                    recon
                    & (
                        (F.col("flag_vertical_port_scan") == 1)
                        | (F.col("flag_horizontal_port_scan") == 1)
                    ),
                    1,
                ).otherwise(0)
            ).alias("recon_either"),
            F.sum(F.when(auth_attack, 1).otherwise(0)).alias("auth_attack_flows"),
            F.sum(
                F.when(auth_attack & (F.col("flag_brute_force_auth") == 1), 1).otherwise(0)
            ).alias("auth_attack_flagged"),
            F.count(F.lit(1)).alias("flows"),
        ]
    )
    row = flagged.agg(*agg_exprs).first()
    per_rule = {}
    for rule_id in [*RULES, "any"]:
        key = f"flag_{rule_id}" if rule_id != "any" else "flag_any"
        per_rule[rule_id] = prf_from_counts(
            int(row[f"{key}_tp"] or 0),
            int(row[f"{key}_fp"] or 0),
            int(row[f"{key}_fn"] or 0),
        )
    recon_flows = int(row["recon_flows"] or 0)
    auth_flows = int(row["auth_attack_flows"] or 0)

    def _ratio(numerator: int, denominator: int) -> float | None:
        if denominator == 0:
            return None
        return numerator / denominator

    alert_counts = {
        record["rule_id"]: int(record["count"])
        for record in alerts.groupBy("rule_id").count().collect()
    }
    return {
        "flows": int(row["flows"]),
        "per_rule": per_rule,
        "alert_counts": alert_counts,
        "alert_rows": int(sum(alert_counts.values())),
        "reconnaissance": {
            "flows": recon_flows,
            "vertical_recall": _ratio(int(row["recon_vertical"] or 0), recon_flows),
            "horizontal_recall": _ratio(int(row["recon_horizontal"] or 0), recon_flows),
            "either_scan_recall": _ratio(int(row["recon_either"] or 0), recon_flows),
        },
        "auth_attack_flows": auth_flows,
        "brute_force_recall_on_auth_attacks": _ratio(
            int(row["auth_attack_flagged"] or 0), auth_flows
        ),
    }
