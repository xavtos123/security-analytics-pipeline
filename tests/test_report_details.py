"""Report writer: hand-formatted figures, escaped HTML, and empty inputs."""

from __future__ import annotations

import json

import numpy as np

from groundline.report import _fmt, _fmt_int, _jsonable, render_report


def _context(**overrides):
    context = {
        "generated_at": "2026-11-29 00:00:00 UTC",
        "ingest": {
            "rows": 1_234_567,
            "attacks": 4,
            "attack_rate": 1 / 3,
            "input_files": ["fixture.csv"],
            "bytes_on_disk": 100,
            "rows_read": 11,
            "rows_corrupt": 1,
            "rows_dropped": 1,
            "min_stime": 1421927414,
            "max_stime": 1421927415,
            "src_ips": 3,
            "categories": [
                {"attack_category": "Normal", "flows": 6},
                {"attack_category": "Generic", "flows": 4},
            ],
            "hourly": [
                {"event_date": "2015-01-22", "hour": 11, "is_attack": 0, "flows": 6},
                {"event_date": "2015-01-22", "hour": 11, "is_attack": 1, "flows": 4},
            ],
        },
        "sampling": {
            "train_sampled": False,
            "train_rows_before_sample": 6,
            "val_sampled": True,
        },
        "test_quantile": 0.8,
        "test_cutoff": 1421927414.5,
        "val_cutoff": 1421927414.2,
        "thresholds": {
            "window": "60 seconds",
            "vertical_min_ports": 20,
            "horizontal_min_hosts": 15,
            "brute_min_flows": 10,
        },
        "rules_full": _rules(precision=None),
        "rules_test": _rules(precision=2 / 3, recall=1 / 7, f1=2 / 9),
        "top_alerts": [
            {
                "rule_id": "horizontal_port_scan",
                "severity": "medium",
                "src_ip": "10.0.0.1",
                "dst_ip": None,
                "dst_port": 80,
                "flow_count": 15,
                "distinct_ports": 1,
                "distinct_dst_ips": 15,
                "labeled_attack_flows": 0,
            }
        ],
        "model": {
            "fit_rows": 4,
            "val_rows": 2,
            "test_rows": 4,
            "fit_attack_rate": 0.5,
            "precision": 2 / 3,
            "recall": 1 / 7,
            "f1": 2 / 9,
            "roc_auc": 0.5,
            "average_precision": 0.5,
            "threshold": 0.25,
            "threshold_source": "validation F1, threshold frozen before test scoring",
            "f1_at_0_5": 0.5,
            "confusion_matrix": [[2, 1], [0, 2]],
            "roc": {"fpr": [0.0, 1.0], "tpr": [0.0, 1.0]},
            "pr": {"precision": [1.0], "recall": [1.0]},
            "examples": [
                {
                    "event_time_utc": "2015-01-22 11:50:14 UTC",
                    "src_ip": "10.0.0.1",
                    "dst_ip": "10.0.0.2",
                    "dst_port": None,
                    "score": 0.5,
                    "is_attack": 1,
                    "attack_category": "Generic <tag>",
                }
            ],
            "isolation_forest": {
                "status": "fit",
                "fit_rows": 20,
                "sampled": False,
                "precision": 0.5,
                "recall": 0.25,
                "f1": 1 / 3,
                "roc_auc": 0.7,
                "threshold_source": "validation F1 on the negated decision function",
                "roc": {"fpr": [0.0, 1.0], "tpr": [0.0, 1.0]},
            },
        },
        "driver_memory": "1g",
        "runtime_seconds": 1.25,
        "versions": {"pyspark": "3.5.10", "python": "3.12.3", "sklearn": "1.9.1"},
        "limitations": "Synthetic context <script> & check.",
    }
    context.update(overrides)
    return context


def _rules(*, precision, recall=0.0, f1=None):
    def row(precision, recall, f1):
        return {
            "tp": 0,
            "fp": 0,
            "fn": 0,
            "flagged_flows": 0,
            "positive_flows": 4,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }

    return {
        "alert_counts": {"vertical_port_scan": 2},
        "per_rule": {
            "vertical_port_scan": row(precision, recall, f1),
            "horizontal_port_scan": row(None, 0, None),
            "brute_force_auth": row(precision, recall, f1),
            "any": row(precision, recall, f1),
        },
        "reconnaissance": {"flows": 4, "either_scan_recall": 0.25},
        "brute_force_recall_on_auth_attacks": None,
        "auth_attack_flows": 0,
    }


def test_format_helpers_and_json_sanitizing():
    assert _fmt(None) == "n/a"
    assert _fmt(2 / 3) == "0.6667"
    assert _fmt(1 / 7) == "0.1429"
    assert _fmt_int(1234567) == "1,234,567"
    assert _fmt_int(None) == "n/a"
    assert _jsonable(float("nan")) is None
    assert _jsonable(float("inf")) is None
    assert _jsonable({"value": np.float64("nan"), "count": np.int64(3)}) == {
        "value": None,
        "count": 3,
    }


def test_report_renders_hand_formatted_metrics_and_escapes_html(tmp_path):
    context = _context()
    context["ingest"]["attack_rate"] = float("nan")
    payload = render_report(context, tmp_path)

    markdown = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "1,234,567" in markdown
    assert "0.6667" in markdown
    assert "0.1429" in markdown
    assert "0.2222" in markdown
    assert "n/a" in markdown
    assert "threshold frozen before test scoring" in markdown
    assert "Isolation forest, fit on 20 benign fitting flows" in markdown
    assert "2015-01-22 11:50:14 UTC" in markdown
    assert "| horizontal_port_scan | medium | 10.0.0.1 |  | 80 | 15 | 1 | 15 | 0 |" in markdown

    html = (tmp_path / "summary.html").read_text(encoding="utf-8")
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "Generic &lt;tag&gt;" in html
    assert "0.6667" in html

    document = json.loads((tmp_path / "metrics.json").read_text(encoding="utf-8"))
    assert document["ingest"]["attack_rate"] is None
    assert "roc" not in document["model"]
    assert "pr" not in document["model"]
    assert "roc" not in document["model"]["isolation_forest"]
    assert payload["model"]["precision"] == 2 / 3

    figures = tmp_path / "figures"
    for name in (
        "attack_categories.png",
        "hourly_volume.png",
        "alerts_by_rule.png",
        "roc.png",
        "confusion_matrix.png",
        "f1_comparison.png",
    ):
        assert (figures / name).stat().st_size > 100


def test_report_skips_empty_charts_and_a_missing_forest(tmp_path):
    context = _context()
    context["ingest"]["categories"] = []
    context["ingest"]["hourly"] = []
    context["model"]["isolation_forest"] = {"status": "skipped", "reason": "unit test"}
    context["model"]["examples"] = []
    context["top_alerts"] = []
    render_report(context, tmp_path)
    figures = tmp_path / "figures"
    assert not (figures / "attack_categories.png").exists()
    assert not (figures / "hourly_volume.png").exists()
    assert (figures / "roc.png").stat().st_size > 100
    markdown = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "Isolation forest was not fit: unit test." in markdown
