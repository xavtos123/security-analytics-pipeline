"""Command line entry points."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from groundline import __version__
from groundline.download import download_dataset
from groundline.pipeline import Config, default_config, run
from groundline.rules import RuleThresholds


def _config_from_args(args: argparse.Namespace) -> Config:
    config = default_config(Path(args.root))
    config.driver_memory = args.driver_memory
    config.max_train_rows = args.max_train_rows
    config.max_val_rows = args.max_val_rows
    config.thresholds = RuleThresholds(
        window=args.window,
        vertical_min_ports=args.vertical_min_ports,
        horizontal_min_hosts=args.horizontal_min_hosts,
        brute_min_flows=args.brute_min_flows,
    )
    if args.inputs:
        config.input_paths = [Path(path) for path in args.inputs]
    return config


def _add_run_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--root", default=".", help="Project root used for data/ and reports/")
    parser.add_argument(
        "--input",
        action="append",
        dest="inputs",
        default=None,
        help=(
            "Headerless CSV to ingest. Repeat to pass more than one file. "
            "Defaults to the four UNSW-NB15 files in data/raw."
        ),
    )
    parser.add_argument("--driver-memory", default="2g")
    parser.add_argument("--max-train-rows", type=int, default=400_000)
    parser.add_argument("--max-val-rows", type=int, default=150_000)
    parser.add_argument("--window", default="60 seconds")
    parser.add_argument("--vertical-min-ports", type=int, default=20)
    parser.add_argument("--horizontal-min-hosts", type=int, default=15)
    parser.add_argument("--brute-min-flows", type=int, default=10)


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    parser = argparse.ArgumentParser(
        prog="groundline",
        description="Security flow analytics pipeline",
    )
    parser.add_argument("--version", action="version", version=f"groundline {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    download = sub.add_parser("download", help="Download UNSW-NB15 CSVs and verify checksums")
    download.add_argument("--root", default=".")

    run_parser = sub.add_parser("run", help="Ingest, detect, train, and write reports/")
    _add_run_flags(run_parser)

    args = parser.parse_args(argv)
    if args.command == "download":
        raw = Path(args.root) / "data" / "raw"
        download_dataset(raw)
        return
    if args.command == "run":
        payload = run(_config_from_args(args))
        model = payload["model"]
        print(
            "holdout precision={precision:.4f} recall={recall:.4f} "
            "f1={f1:.4f} roc_auc={roc_auc}".format(
                precision=model["precision"],
                recall=model["recall"],
                f1=model["f1"],
                roc_auc=None if model["roc_auc"] is None else round(model["roc_auc"], 4),
            )
        )
        print(f"wrote {Path(args.root) / 'reports' / 'summary.md'}")
        return
    raise SystemExit(f"unknown command {args.command}")


if __name__ == "__main__":
    main(sys.argv[1:])
