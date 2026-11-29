"""Read headerless UNSW-NB15 CSVs and write date-partitioned Parquet."""

from __future__ import annotations

import logging
from pathlib import Path

from pyspark.sql import DataFrame, SparkSession
from pyspark.sql import functions as F

from groundline.features import CURATED_WRITE_COLUMNS, normalize, raw_schema

logger = logging.getLogger("groundline")


def read_raw(spark: SparkSession, paths: list[Path]) -> DataFrame:
    schema = raw_schema()
    return (
        spark.read.option("header", "false")
        .option("mode", "PERMISSIVE")
        .option("columnNameOfCorruptRecord", "_corrupt_record")
        .option("ignoreLeadingWhiteSpace", "true")
        .option("ignoreTrailingWhiteSpace", "true")
        .schema(schema)
        .csv([str(path) for path in paths])
    )


def ingest(spark: SparkSession, paths: list[Path], output: Path) -> tuple[DataFrame, dict]:
    """Normalize ``paths`` and overwrite ``output`` as Parquet partitioned by event_date."""
    if not paths:
        raise ValueError("no input files")
    raw = read_raw(spark, paths)
    quality = raw.agg(
        F.count(F.lit(1)).alias("rows_read"),
        F.sum(F.when(F.col("_corrupt_record").isNotNull(), 1).otherwise(0)).alias("rows_corrupt"),
    ).first()
    curated = normalize(raw).select(*CURATED_WRITE_COLUMNS)
    output.mkdir(parents=True, exist_ok=True)
    (
        curated.write.mode("overwrite")
        .partitionBy("event_date")
        .parquet(str(output))
    )
    stored = spark.read.parquet(str(output))
    summary = stored.agg(
        F.count(F.lit(1)).alias("rows"),
        F.sum("is_attack").alias("attacks"),
        F.min("stime").alias("min_stime"),
        F.max("stime").alias("max_stime"),
        F.countDistinct("src_ip").alias("src_ips"),
        F.countDistinct("dst_ip").alias("dst_ips"),
    ).first()
    categories = [
        {"attack_category": row["attack_category"], "flows": int(row["flows"])}
        for row in stored.groupBy("attack_category")
        .count()
        .withColumnRenamed("count", "flows")
        .orderBy(F.desc("flows"))
        .collect()
    ]
    by_file = [
        {"source_file": row["source_file"], "flows": int(row["flows"])}
        for row in stored.groupBy("source_file")
        .count()
        .withColumnRenamed("count", "flows")
        .orderBy("source_file")
        .collect()
    ]
    hourly = [
        {
            "event_date": row["event_date"].isoformat() if row["event_date"] is not None else None,
            "hour": int(row["hour"]) if row["hour"] is not None else None,
            "is_attack": int(row["is_attack"]),
            "flows": int(row["flows"]),
        }
        for row in stored.groupBy("event_date", "hour", "is_attack")
        .count()
        .withColumnRenamed("count", "flows")
        .orderBy("event_date", "hour", "is_attack")
        .collect()
    ]
    rows = int(summary["rows"])
    attacks = int(summary["attacks"] or 0)
    stats = {
        "rows_read": int(quality["rows_read"]),
        "rows_corrupt": int(quality["rows_corrupt"] or 0),
        "rows": rows,
        "rows_dropped": int(quality["rows_read"]) - rows,
        "attacks": attacks,
        "benign": rows - attacks,
        "attack_rate": (attacks / rows) if rows else None,
        "min_stime": int(summary["min_stime"]) if summary["min_stime"] is not None else None,
        "max_stime": int(summary["max_stime"]) if summary["max_stime"] is not None else None,
        "src_ips": int(summary["src_ips"]),
        "dst_ips": int(summary["dst_ips"]),
        "bytes_on_disk": int(sum(path.stat().st_size for path in paths)),
        "input_files": [path.name for path in paths],
        "categories": categories,
        "by_file": by_file,
        "hourly": hourly,
        "partitioned_by": "event_date",
    }
    logger.info(
        "ingested %s flows (%s attacks) from %s files",
        rows,
        attacks,
        len(paths),
    )
    return stored, stats
