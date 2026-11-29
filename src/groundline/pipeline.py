"""End-to-end ingest, rules, models, and report."""

from __future__ import annotations

import logging
import platform
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd
import pyspark
import sklearn
from pyspark.sql import DataFrame
from pyspark.sql import functions as F
from pyspark.storagelevel import StorageLevel

from groundline import __version__
from groundline.dataset import DATASET_NAME, ZENODO_DOI, ZENODO_LICENSE
from groundline.ingest import ingest
from groundline.model import train_and_evaluate
from groundline.report import render_report
from groundline.rules import RuleThresholds, detection_rules, score_rules, with_window
from groundline.schema import MODEL_FEATURES
from groundline.spark_session import build_spark

logger = logging.getLogger("groundline")

LIMITATIONS = (
    "Rule thresholds are round operational cutoffs. They were not searched against labels. "
    "This capture has only a few dozen addresses, so a horizontal scan of 15 destinations "
    "inside 60 seconds may never occur; a zero count is a result, not a missing rule. "
    "Flow-level rule recall against every attack label stays low because most labeled attacks "
    "are not scans or password guessing. The gradient boosting threshold was chosen on a "
    "later slice of the training period and then frozen. Source and destination TTL were "
    "left out of the model: the traffic generator often stamps attack flows with a distinctive "
    "TTL. Author-computed ct_* counts were left out as well. The published UNSW-NB15 "
    "train/test files were not used; those files are rebalanced and have no addresses. "
    "Metrics are for this single-machine local-Spark run. They are not a detection rate for "
    "a spacecraft, a ground station, or any other operational network."
)


@dataclass
class Config:
    raw_dir: Path
    curated_dir: Path
    alerts_dir: Path
    model_dir: Path
    spark_local_dir: Path
    reports_dir: Path
    input_paths: list[Path] | None = None
    thresholds: RuleThresholds = field(default_factory=RuleThresholds)
    test_fraction: float = 0.2
    validation_quantile: float = 0.85
    max_train_rows: int | None = 400_000
    max_val_rows: int | None = 150_000
    max_if_rows: int = 80_000
    seed: int = 42
    driver_memory: str = "2g"
    shuffle_partitions: int = 8


def default_config(root: Path | None = None) -> Config:
    root = root or Path.cwd()
    data = root / "data"
    return Config(
        raw_dir=data / "raw",
        curated_dir=data / "curated" / "flows",
        alerts_dir=data / "curated" / "alerts",
        model_dir=data / "model_input",
        spark_local_dir=data / "spark",
        reports_dir=root / "reports",
    )


def resolve_inputs(config: Config) -> list[Path]:
    if config.input_paths:
        missing = [path for path in config.input_paths if not path.exists()]
        if missing:
            raise FileNotFoundError(f"missing input files: {missing}")
        return list(config.input_paths)
    from groundline.dataset import FILES

    paths = [config.raw_dir / str(spec["name"]) for spec in FILES]
    missing = [path for path in paths if not path.exists()]
    if missing:
        raise FileNotFoundError(
            "dataset files are not in "
            f"{config.raw_dir}. Run `python -m groundline download` first. Missing: {missing}"
        )
    return paths


def _quantile(frame: DataFrame, column: str, q: float) -> float:
    value = frame.select(F.expr(f"percentile({column}, {q:.6f})")).first()[0]
    if value is None:
        raise RuntimeError(f"could not compute percentile({column}, {q})")
    return float(value)


def split_flows(
    flows: DataFrame,
    test_fraction: float,
    validation_quantile: float,
) -> tuple[DataFrame, DataFrame, DataFrame, float, float]:
    """Split ``flows`` into fit, validation, and test by the ``stime`` quantile.

    Test is every flow at or above the ``1 - test_fraction`` quantile. Validation
    is the latest slice of what remains, from ``validation_quantile`` upward.
    Both cutoffs are fixed before any row is sampled for training.
    """
    test_cutoff = _quantile(flows, "stime", 1 - test_fraction)
    train_flows = flows.filter(F.col("stime") < F.lit(test_cutoff))
    val_cutoff = _quantile(train_flows, "stime", validation_quantile)
    fit_flows = train_flows.filter(F.col("stime") < F.lit(val_cutoff))
    val_flows = train_flows.filter(F.col("stime") >= F.lit(val_cutoff))
    test_flows = flows.filter(F.col("stime") >= F.lit(test_cutoff))
    return fit_flows, val_flows, test_flows, test_cutoff, val_cutoff


def assert_time_slices_do_not_overlap(
    fit_pdf: pd.DataFrame,
    val_pdf: pd.DataFrame,
    test_pdf: pd.DataFrame,
) -> None:
    """Raise when fit or test is empty, or when an earlier slice reaches a later one."""
    if fit_pdf.empty or test_pdf.empty:
        raise RuntimeError(
            "time split produced an empty fit or test slice; "
            f"fit={len(fit_pdf)} val={len(val_pdf)} test={len(test_pdf)}"
        )
    if float(fit_pdf["stime"].max()) >= float(test_pdf["stime"].min()):
        raise RuntimeError("fitting flows overlap the test slice")
    if not val_pdf.empty and float(fit_pdf["stime"].max()) >= float(val_pdf["stime"].min()):
        raise RuntimeError("fitting flows overlap the validation slice")


def _stratified_cap(frame: DataFrame, limit: int | None, seed: int) -> tuple[DataFrame, int, bool]:
    counts = {
        int(row["is_attack"]): int(row["count"])
        for row in frame.groupBy("is_attack").count().collect()
    }
    total = sum(counts.values())
    if limit is None or total <= limit or total == 0:
        return frame, total, False
    fraction = limit / total
    sampled = frame.sampleBy("is_attack", {key: fraction for key in counts}, seed=seed)
    return sampled, total, True


def _alert_records(alerts: DataFrame, limit: int = 30) -> list[dict]:
    rows = alerts.orderBy(F.desc("flow_count"), F.desc("distinct_ports")).limit(limit).collect()
    records = []
    for row in rows:
        start = row["window_start"]
        end = row["window_end"]
        records.append(
            {
                "alert_id": row["alert_id"],
                "rule_id": row["rule_id"],
                "rule_name": row["rule_name"],
                "severity": row["severity"],
                "src_ip": row["src_ip"],
                "dst_ip": row["dst_ip"],
                "dst_port": None if row["dst_port"] is None else int(row["dst_port"]),
                "window_start": start.isoformat() if start is not None else None,
                "window_end": end.isoformat() if end is not None else None,
                "flow_count": int(row["flow_count"]),
                "distinct_ports": int(row["distinct_ports"]),
                "distinct_dst_ips": int(row["distinct_dst_ips"]),
                "labeled_attack_flows": int(row["labeled_attack_flows"] or 0),
                "mitre_id": row["mitre_id"],
                "mitre_name": row["mitre_name"],
                "evidence": row["evidence"],
            }
        )
    return records


def _keep_columns() -> list[str]:
    columns = ["src_ip", "dst_ip", "stime", "is_attack", "attack_category", *MODEL_FEATURES]
    seen = []
    for column in columns:
        if column not in seen:
            seen.append(column)
    return seen


def run(config: Config, stop_spark: bool = True) -> dict:
    """Ingest, detect, train, and write the report. Returns the metrics payload."""
    started = time.perf_counter()
    paths = resolve_inputs(config)
    spark = build_spark(
        driver_memory=config.driver_memory,
        shuffle_partitions=config.shuffle_partitions,
        local_dir=config.spark_local_dir,
    )
    try:
        logger.info("ingesting %s files", len(paths))
        _, stats = ingest(spark, paths, config.curated_dir)
        flows = spark.read.parquet(str(config.curated_dir)).withColumn(
            "is_attack", F.col("is_attack").cast("int")
        )
        flows = flows.withColumn("flow_id", F.monotonically_increasing_id())
        fit_flows, val_flows, test_flows, test_cutoff, val_cutoff = split_flows(
            flows, config.test_fraction, config.validation_quantile
        )

        windowed = with_window(flows, config.thresholds.window).persist(
            StorageLevel.MEMORY_AND_DISK
        )
        windowed.count()
        alerts = detection_rules(windowed, config.thresholds)
        alerts = alerts.persist(StorageLevel.MEMORY_AND_DISK)
        rules_full = score_rules(windowed, alerts)
        heldout = windowed.filter(F.col("stime") >= F.lit(test_cutoff))
        alerts_test = detection_rules(heldout, config.thresholds)
        rules_test = score_rules(heldout, alerts_test)
        top_alerts = _alert_records(alerts)
        config.alerts_dir.parent.mkdir(parents=True, exist_ok=True)
        alerts.write.mode("overwrite").parquet(str(config.alerts_dir))

        keep = _keep_columns()
        fit_capped, fit_before, fit_sampled = _stratified_cap(
            fit_flows.select(*keep), config.max_train_rows, config.seed
        )
        val_capped, val_before, val_sampled = _stratified_cap(
            val_flows.select(*keep), config.max_val_rows, config.seed + 1
        )
        config.model_dir.mkdir(parents=True, exist_ok=True)
        fit_path = config.model_dir / "fit"
        val_path = config.model_dir / "val"
        test_path = config.model_dir / "test"
        fit_capped.write.mode("overwrite").parquet(str(fit_path))
        val_capped.write.mode("overwrite").parquet(str(val_path))
        test_flows.select(*keep).write.mode("overwrite").parquet(str(test_path))
        windowed.unpersist()
        alerts.unpersist()
    finally:
        if stop_spark:
            spark.stop()

    fit_pdf = pd.read_parquet(fit_path)
    val_pdf = pd.read_parquet(val_path)
    test_pdf = pd.read_parquet(test_path)
    assert_time_slices_do_not_overlap(fit_pdf, val_pdf, test_pdf)

    logger.info(
        "training on %s flows, validating on %s, testing on %s",
        len(fit_pdf),
        len(val_pdf),
        len(test_pdf),
    )
    model = train_and_evaluate(
        fit_pdf,
        val_pdf,
        test_pdf,
        seed=config.seed,
        max_if_rows=config.max_if_rows,
    )
    sampling = {
        "max_train_rows": config.max_train_rows,
        "max_val_rows": config.max_val_rows,
        "train_sampled": fit_sampled,
        "train_rows_before_sample": fit_before,
        "train_rows_after_sample": int(len(fit_pdf)),
        "val_sampled": val_sampled,
        "val_rows_before_sample": val_before,
        "val_rows_after_sample": int(len(val_pdf)),
        "test_sampled": False,
        "test_rows": int(len(test_pdf)),
        "seed": config.seed,
    }
    context = {
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "project_version": __version__,
        "dataset": {
            "name": DATASET_NAME,
            "doi": ZENODO_DOI,
            "license": ZENODO_LICENSE,
        },
        "driver_memory": config.driver_memory,
        "runtime_seconds": time.perf_counter() - started,
        "versions": {
            "python": platform.python_version(),
            "pyspark": pyspark.__version__,
            "sklearn": sklearn.__version__,
            "pandas": pd.__version__,
        },
        "ingest": stats,
        "test_quantile": 1 - config.test_fraction,
        "test_cutoff": test_cutoff,
        "val_cutoff": val_cutoff,
        "validation_quantile_within_train": config.validation_quantile,
        "thresholds": {
            "window": config.thresholds.window,
            "vertical_min_ports": config.thresholds.vertical_min_ports,
            "horizontal_min_hosts": config.thresholds.horizontal_min_hosts,
            "brute_min_flows": config.thresholds.brute_min_flows,
        },
        "rules_full": rules_full,
        "rules_test": rules_test,
        "top_alerts": top_alerts,
        "sampling": sampling,
        "model": model,
        "limitations": LIMITATIONS,
    }
    payload = render_report(context, config.reports_dir)
    logger.info(
        "holdout precision %.3f recall %.3f f1 %.3f roc_auc %s",
        model["precision"],
        model["recall"],
        model["f1"],
        model["roc_auc"],
    )
    return payload
