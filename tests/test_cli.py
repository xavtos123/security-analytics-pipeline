"""CLI wiring, and one offline end-to-end run of the fixture."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from groundline.cli import main
from groundline.pipeline import resolve_inputs
from tests.conftest import FIXTURE

ROOT = Path(__file__).resolve().parents[1]


def test_cli_run_passes_flags_through(monkeypatch, tmp_path, capsys):
    seen = {}

    def fake_run(config, stop_spark=True):
        seen["config"] = config
        seen["stop_spark"] = stop_spark
        return {"model": {"precision": 0.5, "recall": 0.25, "f1": 0.125, "roc_auc": 0.75}}

    monkeypatch.setattr("groundline.cli.run", fake_run)
    main(
        [
            "run",
            "--root",
            str(tmp_path),
            "--input",
            str(FIXTURE),
            "--input",
            str(tmp_path / "also.csv"),
            "--driver-memory",
            "1g",
            "--max-train-rows",
            "12",
            "--max-val-rows",
            "7",
            "--window",
            "30 seconds",
            "--vertical-min-ports",
            "4",
            "--horizontal-min-hosts",
            "3",
            "--brute-min-flows",
            "2",
        ]
    )
    config = seen["config"]
    assert seen["stop_spark"] is True
    assert config.input_paths == [FIXTURE, tmp_path / "also.csv"]
    assert config.driver_memory == "1g"
    assert config.max_train_rows == 12
    assert config.max_val_rows == 7
    assert config.thresholds.window == "30 seconds"
    assert config.thresholds.vertical_min_ports == 4
    assert config.thresholds.horizontal_min_hosts == 3
    assert config.thresholds.brute_min_flows == 2
    stdout = capsys.readouterr().out
    assert "holdout precision=0.5000 recall=0.2500 f1=0.1250 roc_auc=0.75" in stdout
    assert f"wrote {tmp_path / 'reports' / 'summary.md'}" in stdout


def test_cli_prints_none_when_roc_auc_is_missing(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(
        "groundline.cli.run",
        lambda config, stop_spark=True: {
            "model": {"precision": 0, "recall": 0, "f1": 0, "roc_auc": None}
        },
    )
    main(["run", "--root", str(tmp_path), "--input", str(FIXTURE)])
    assert "roc_auc=None" in capsys.readouterr().out


def test_cli_download_uses_the_raw_directory(monkeypatch, tmp_path):
    seen = {}

    def fake_download(raw):
        seen["raw"] = raw
        return []

    monkeypatch.setattr("groundline.cli.download_dataset", fake_download)
    main(["download", "--root", str(tmp_path)])
    assert seen["raw"] == tmp_path / "data" / "raw"


def test_cli_version_and_unknown_command(capsys):
    with pytest.raises(SystemExit) as version:
        main(["--version"])
    assert version.value.code == 0
    assert "groundline 0.1.0" in capsys.readouterr().out

    with pytest.raises(SystemExit) as unknown:
        main(["nope"])
    assert unknown.value.code == 2


def test_cli_run_reports_a_missing_input(tmp_path):
    missing = tmp_path / "missing.csv"
    with pytest.raises(FileNotFoundError, match="missing.csv"):
        main(["run", "--root", str(tmp_path), "--input", str(missing)])


def test_resolve_inputs_requires_the_zenodo_names(tmp_path):
    from groundline.pipeline import default_config

    config = default_config(tmp_path)
    with pytest.raises(FileNotFoundError, match="UNSW-NB15_1.csv"):
        resolve_inputs(config)
    present = tmp_path / "local.csv"
    present.write_text("x\n", encoding="utf-8")
    config.input_paths = [present]
    assert resolve_inputs(config) == [present]

    from groundline.dataset import FILES

    for spec in FILES:
        (config.raw_dir / str(spec["name"])).parent.mkdir(parents=True, exist_ok=True)
        (config.raw_dir / str(spec["name"])).write_text("x\n", encoding="utf-8")
    config.input_paths = None
    assert resolve_inputs(config) == [config.raw_dir / str(spec["name"]) for spec in FILES]


def test_cli_run_on_the_fixture_is_offline(tmp_path):
    env = os.environ.copy()
    env["SPARK_LOCAL_IP"] = "127.0.0.1"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "groundline",
            "run",
            "--root",
            str(tmp_path),
            "--input",
            str(FIXTURE),
            "--driver-memory",
            "1g",
            "--max-train-rows",
            "1000",
            "--max-val-rows",
            "1000",
        ],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        cwd=ROOT,
    )
    assert completed.returncode == 0, completed.stderr
    assert "holdout precision=" in completed.stdout
    assert "wrote " in completed.stdout
    assert (tmp_path / "reports" / "summary.md").is_file()
    assert (tmp_path / "reports" / "summary.html").is_file()
    assert (tmp_path / "reports" / "figures" / "roc.png").stat().st_size > 100
    metrics = json.loads((tmp_path / "reports" / "metrics.json").read_text(encoding="utf-8"))
    assert metrics["ingest"]["rows"] == 162
    assert metrics["ingest"]["rows_corrupt"] == 2
    assert metrics["ingest"]["input_files"] == [FIXTURE.name]
    assert metrics["model"]["test_rows"] > 0
    assert "frozen" in metrics["model"]["threshold_source"]
    assert not (tmp_path / "data" / "raw").exists()


def test_ci_workflow_does_not_download_the_dataset():
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "groundline download" not in text
    assert "zenodo.org" not in text
    assert "--cov=groundline" in text
