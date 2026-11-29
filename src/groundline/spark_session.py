"""Local-mode Spark sessions for ingest and detection."""

from __future__ import annotations

import os
from pathlib import Path

from pyspark.sql import SparkSession


def build_spark(
    app: str = "groundline",
    driver_memory: str = "2g",
    shuffle_partitions: int = 8,
    local_dir: Path | None = None,
) -> SparkSession:
    """Start a single-node Spark session.

    Local mode is the supported scale for this project. It is not a stand-in
    for a multi-node cluster; the README states the machine and row count used.
    """
    os.environ.setdefault("SPARK_LOCAL_IP", "127.0.0.1")
    builder = (
        SparkSession.builder.appName(app)
        .master("local[*]")
        .config("spark.driver.memory", driver_memory)
        .config("spark.driver.maxResultSize", "1g")
        .config("spark.sql.shuffle.partitions", str(shuffle_partitions))
        .config("spark.default.parallelism", str(shuffle_partitions))
        .config("spark.ui.enabled", "false")
        .config("spark.sql.session.timeZone", "UTC")
        .config("spark.sql.catalogImplementation", "in-memory")
        .config("spark.sql.execution.arrow.pyspark.enabled", "true")
        .config("spark.sql.csv.parser.columnPruning.enabled", "false")
        .config("spark.driver.host", "127.0.0.1")
    )
    if local_dir is not None:
        local_dir.mkdir(parents=True, exist_ok=True)
        builder = builder.config("spark.local.dir", str(local_dir))
    spark = builder.getOrCreate()
    spark.sparkContext.setLogLevel("ERROR")
    return spark
