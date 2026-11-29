"""Type normalization and flow-level features.

The curated columns are observable on a single flow record. The UNSW-NB15
``ct_*`` aggregates are retained on the raw frame for traceability but are not
copied into the model matrix. Those aggregates were computed by the dataset
authors over a connection window and can dominate a classifier without being
features an operator would recompute the same way.
"""

from __future__ import annotations

from pyspark.sql import DataFrame
from pyspark.sql import functions as F
from pyspark.sql.types import DoubleType, LongType, StringType, StructField, StructType

from groundline.schema import (
    ATTACK_CATEGORY_MAP,
    AUTH_PORTS,
    AUTH_SERVICES,
    DOUBLE_COLUMNS,
    LONG_COLUMNS,
    RAW_COLUMNS,
)

_BAD_NUMERIC = ["infinity", "-infinity", "+infinity", "inf", "-inf", "+inf", "nan", "null", "none"]


def raw_schema() -> StructType:
    fields = [StructField(name, StringType(), True) for name in RAW_COLUMNS]
    fields.append(StructField("_corrupt_record", StringType(), True))
    return StructType(fields)


def _numeric(column: str, spark_type: str):
    text = F.trim(F.col(column))
    lowered = F.lower(text)
    invalid = text.isNull() | (text == "") | lowered.isin(*_BAD_NUMERIC)
    return F.when(invalid, F.lit(None)).otherwise(text.cast(spark_type))


def _category_map_expr(column: str):
    pairs: list[F.Column] = []
    for key, value in ATTACK_CATEGORY_MAP.items():
        pairs.extend([F.lit(key), F.lit(value)])
    mapping = F.create_map(*pairs)
    cleaned = F.lower(F.trim(F.col(column)))
    blank = cleaned.isNull() | (cleaned == "")
    mapped = mapping[cleaned]
    return (
        F.when(blank & (F.col("label") == 0), F.lit("Normal"))
        .when(blank, F.lit("Unspecified"))
        .when(mapped.isNotNull(), mapped)
        .otherwise(F.initcap(cleaned))
    )


def _bucket(column: str, known: list[str], missing_label: str = "other"):
    text = F.lower(F.trim(F.col(column)))
    missing = text.isNull() | (text == "") | (text == "-")
    return (
        F.when(missing, F.lit(missing_label))
        .when(text.isin(*known), text)
        .otherwise(F.lit("other"))
    )


def normalize(raw: DataFrame) -> DataFrame:
    """Cast the headerless CSV, drop corrupt rows, and attach derived features."""
    selected = []
    for name in RAW_COLUMNS:
        if name in LONG_COLUMNS:
            selected.append(_numeric(name, "long").alias(name))
        elif name in DOUBLE_COLUMNS:
            selected.append(_numeric(name, "double").alias(name))
        else:
            selected.append(F.trim(F.col(name)).alias(name))
    frame = raw.select(*selected, F.col("_corrupt_record"))
    frame = frame.filter(F.col("_corrupt_record").isNull()).drop("_corrupt_record")
    frame = frame.filter(
        F.col("srcip").isNotNull()
        & (F.col("srcip") != "")
        & F.col("stime").isNotNull()
        & F.col("label").isNotNull()
        & F.col("label").isin(0, 1)
    )

    known_proto = ["tcp", "udp", "icmp", "arp", "unas", "ospf", "sctp"]
    known_service = [
        "dns",
        "http",
        "ftp",
        "ftp-data",
        "smtp",
        "ssh",
        "pop3",
        "ssl",
        "snmp",
        "dhcp",
        "irc",
        "radius",
        "imap",
    ]
    known_state = ["con", "int", "fin", "req", "rst", "acc", "clo", "eco", "par"]

    sbytes = F.col("sbytes").cast(DoubleType())
    dbytes = F.col("dbytes").cast(DoubleType())
    spkts = F.col("spkts").cast(DoubleType())
    dpkts = F.col("dpkts").cast(DoubleType())
    service_l = F.lower(F.trim(F.col("service")))

    frame = (
        frame.withColumn("src_ip", F.col("srcip"))
        .withColumn("dst_ip", F.col("dstip"))
        .withColumn("src_port", F.col("sport").cast(LongType()))
        .withColumn("dst_port", F.col("dsport").cast(LongType()))
        .withColumn("protocol", F.lower(F.col("proto")))
        .withColumn("service", service_l)
        .withColumn("state", F.upper(F.trim(F.col("state"))))
        .withColumn("event_ts", F.to_timestamp(F.from_unixtime(F.col("stime"))))
        .withColumn("event_date", F.to_date(F.col("event_ts")))
        .withColumn("hour", F.hour(F.col("event_ts")))
        .withColumn("label", F.col("label").cast(LongType()))
        .withColumn("is_attack", F.col("label").cast("int"))
        .withColumn("attack_category", _category_map_expr("attack_cat"))
        .withColumn(
            "is_auth_port",
            F.when(
                F.col("dsport").isNotNull()
                & F.col("dsport").isin(*[int(p) for p in sorted(AUTH_PORTS)]),
                F.lit(1),
            ).otherwise(F.lit(0)),
        )
        .withColumn(
            "is_auth_service",
            F.when(
                service_l.isNotNull() & service_l.isin(*sorted(AUTH_SERVICES)),
                F.lit(1),
            ).otherwise(F.lit(0)),
        )
        .withColumn("proto_group", _bucket("proto", known_proto))
        .withColumn("service_group", _bucket("service", known_service, missing_label="none"))
        .withColumn("state_group", _bucket("state", known_state))
        .withColumn("byte_ratio", sbytes / (sbytes + dbytes + F.lit(1.0)))
        .withColumn("pkt_ratio", spkts / (spkts + dpkts + F.lit(1.0)))
        .withColumn("log_sbytes", F.log1p(F.greatest(sbytes, F.lit(0.0))))
        .withColumn("log_dbytes", F.log1p(F.greatest(dbytes, F.lit(0.0))))
        .withColumn(
            "log_dur",
            F.log1p(F.greatest(F.col("dur").cast(DoubleType()), F.lit(0.0))),
        )
        .withColumn(
            "source_file",
            F.regexp_extract(F.input_file_name(), r"([^/]+)$", 1),
        )
    )
    frame = frame.filter(F.col("event_ts").isNotNull() & F.col("event_date").isNotNull())
    return frame


CURATED_WRITE_COLUMNS: list[str] = [
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "service",
    "state",
    "event_ts",
    "event_date",
    "hour",
    "stime",
    "ltime",
    "dur",
    "sbytes",
    "dbytes",
    "spkts",
    "dpkts",
    "sttl",
    "dttl",
    "sloss",
    "dloss",
    "sload",
    "dload",
    "smean",
    "dmean",
    "sjit",
    "djit",
    "sinpkt",
    "dinpkt",
    "tcprtt",
    "synack",
    "ackdat",
    "swin",
    "dwin",
    "trans_depth",
    "res_bdy_len",
    "is_sm_ips_ports",
    "is_ftp_login",
    "attack_category",
    "label",
    "is_attack",
    "is_auth_port",
    "is_auth_service",
    "proto_group",
    "service_group",
    "state_group",
    "byte_ratio",
    "pkt_ratio",
    "log_sbytes",
    "log_dbytes",
    "log_dur",
    "source_file",
]
