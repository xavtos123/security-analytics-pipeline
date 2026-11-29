"""Markdown and HTML summaries. Charts are written next to the report."""

from __future__ import annotations

import html
import json
import math
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

NAVY = "#1f4e79"
RUST = "#b85c38"
TEAL = "#2a6f6f"
SLATE = "#4d5b6a"
GOLD = "#c4a35a"


def _jsonable(value):
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return None
    if isinstance(value, (np.floating,)):
        number = float(value)
        return None if math.isnan(number) or math.isinf(number) else number
    if isinstance(value, (np.integer,)):
        return int(value)
    return value


def _fmt(value, digits: int = 4) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def _fmt_int(value) -> str:
    if value is None:
        return "n/a"
    return f"{int(value):,}"


def _style_ax(ax, title: str, xlabel: str, ylabel: str) -> None:
    ax.set_title(title)
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)


def _save(fig, path: Path) -> None:
    fig.tight_layout()
    fig.savefig(path, dpi=140)
    plt.close(fig)


def _chart_categories(context: dict, path: Path) -> None:
    rows = context["ingest"]["categories"]
    if not rows:
        return
    labels = [row["attack_category"] for row in rows]
    values = [row["flows"] for row in rows]
    colors = [TEAL if label == "Normal" else RUST for label in labels]
    fig, ax = plt.subplots(figsize=(8.2, 4.4))
    ax.barh(labels[::-1], values[::-1], color=colors[::-1])
    _style_ax(ax, "Flows by attack category", "Flows", "")
    _save(fig, path)


def _chart_timeline(context: dict, path: Path) -> None:
    hourly = context["ingest"]["hourly"]
    if not hourly:
        return
    keys = sorted({(row["event_date"], row["hour"]) for row in hourly})
    labels = [f"{day[5:]} {hour:02d}:00" for day, hour in keys]
    benign = []
    attack = []
    index = {(row["event_date"], row["hour"], row["is_attack"]): row["flows"] for row in hourly}
    for key in keys:
        benign.append(index.get((*key, 0), 0))
        attack.append(index.get((*key, 1), 0))
    fig, ax = plt.subplots(figsize=(8.6, 4.2))
    ax.bar(labels, benign, color=NAVY, label="Benign")
    ax.bar(labels, attack, bottom=benign, color=RUST, label="Attack")
    _style_ax(ax, "Flow volume by hour (UTC)", "Hour", "Flows")
    ax.legend(frameon=False)
    ax.tick_params(axis="x", labelrotation=60)
    _save(fig, path)


def _chart_alerts(context: dict, path: Path) -> None:
    counts = context["rules_full"]["alert_counts"]
    labels = ["vertical_port_scan", "horizontal_port_scan", "brute_force_auth"]
    values = [counts.get(label, 0) for label in labels]
    fig, ax = plt.subplots(figsize=(7.4, 4.0))
    ax.bar(labels, values, color=[NAVY, TEAL, GOLD])
    _style_ax(ax, "Rule alerts on the full curated table", "Rule", "Alerts")
    _save(fig, path)


def _chart_roc(context: dict, path: Path) -> None:
    fig, ax = plt.subplots(figsize=(6.4, 5.2))
    ax.plot([0, 1], [0, 1], color="#bbbbbb", linewidth=1, label="Chance")
    model = context["model"]
    if model["roc"]["fpr"]:
        ax.plot(model["roc"]["fpr"], model["roc"]["tpr"], color=NAVY, label="Gradient boosting")
        cm = model["confusion_matrix"]
        tn, fp = cm[0]
        fn, tp = cm[1]
        if (fp + tn) and (tp + fn):
            ax.scatter([fp / (fp + tn)], [tp / (tp + fn)], color=NAVY, zorder=3)
    forest = model["isolation_forest"]
    if forest.get("status") == "fit" and forest.get("roc", {}).get("fpr"):
        ax.plot(
            forest["roc"]["fpr"],
            forest["roc"]["tpr"],
            color=RUST,
            label="Isolation forest",
        )
    _style_ax(ax, "ROC on the time-held-out flows", "False positive rate", "True positive rate")
    ax.legend(frameon=False)
    _save(fig, path)


def _chart_confusion(context: dict, path: Path) -> None:
    matrix = np.array(context["model"]["confusion_matrix"], dtype=float)
    fig, ax = plt.subplots(figsize=(5.2, 4.4))
    image = ax.imshow(matrix, cmap="Blues")
    ax.set_xticks([0, 1], ["Pred benign", "Pred attack"])
    ax.set_yticks([0, 1], ["True benign", "True attack"])
    ax.set_title("Gradient boosting confusion matrix")
    for (row, col), value in np.ndenumerate(matrix):
        color = "white" if value > matrix.max() / 2 else SLATE
        ax.text(col, row, f"{int(value):,}", ha="center", va="center", color=color)
    fig.colorbar(image, ax=ax, fraction=0.046)
    _save(fig, path)


def _chart_f1(context: dict, path: Path) -> None:
    test_rules = context["rules_test"]["per_rule"]
    pairs = [
        ("Any rule", test_rules["any"]["f1"], TEAL),
        ("Gradient boosting", context["model"]["f1"], NAVY),
        ("Isolation forest", context["model"]["isolation_forest"].get("f1"), RUST),
    ]
    pairs = [item for item in pairs if item[1] is not None]
    fig, ax = plt.subplots(figsize=(7.2, 4.0))
    ax.bar(
        [item[0] for item in pairs],
        [item[1] for item in pairs],
        color=[item[2] for item in pairs],
    )
    ax.set_ylim(0, 1)
    _style_ax(ax, "F1 on the time-held-out flows", "", "F1")
    _save(fig, path)


def _rule_table(metrics: dict) -> list[str]:
    lines = [
        "| Rule | Alerts | Precision | Recall | F1 | Flagged flows |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    counts = metrics["alert_counts"]
    for rule_id in ["vertical_port_scan", "horizontal_port_scan", "brute_force_auth", "any"]:
        row = metrics["per_rule"][rule_id]
        alert_cell = "—" if rule_id == "any" else _fmt_int(counts.get(rule_id, 0))
        lines.append(
            "| {rule} | {alerts} | {precision} | {recall} | {f1} | {flagged} |".format(
                rule=rule_id,
                alerts=alert_cell,
                precision=_fmt(row["precision"]),
                recall=_fmt(row["recall"]),
                f1=_fmt(row["f1"]),
                flagged=_fmt_int(row["flagged_flows"]),
            )
        )
    return lines


def _markdown(context: dict) -> str:
    ingest = context["ingest"]
    model = context["model"]
    forest = model["isolation_forest"]
    sampling = context["sampling"]
    recon = context["rules_test"]["reconnaissance"]
    lines = [
        "# Groundline detection report",
        "",
        f"Generated {context['generated_at']}.",
        "",
        "## Data",
        "",
        (
            f"Curated table: {_fmt_int(ingest['rows'])} flows "
            f"({_fmt_int(ingest['attacks'])} labeled attacks, "
            f"attack rate {_fmt(ingest['attack_rate'])}) "
            f"from {', '.join(ingest['input_files'])}."
        ),
        (
            f"Input size {_fmt_int(ingest['bytes_on_disk'])} bytes. "
            f"Rows read {_fmt_int(ingest['rows_read'])}, "
            f"corrupt {_fmt_int(ingest['rows_corrupt'])}, "
            f"dropped {_fmt_int(ingest['rows_dropped'])}."
        ),
        (
            f"Time span (Unix start time) {ingest['min_stime']} to {ingest['max_stime']}. "
            f"Distinct source addresses {_fmt_int(ingest['src_ips'])}."
        ),
        "",
        "## Holdout",
        "",
        (
            f"Test flows are those with `stime` at or above the "
            f"{_fmt(context['test_quantile'], 2)} quantile "
            f"(cutoff {context['test_cutoff']}). "
            f"Validation is the latest portion of the remaining flows "
            f"(cutoff {context['val_cutoff']}), and is used only to choose thresholds."
        ),
        (
            f"Gradient boosting was fit on {_fmt_int(model['fit_rows'])} flows "
            f"(attack rate {_fmt(model['fit_attack_rate'])}). "
            f"Training sample applied: {sampling['train_sampled']}. "
            f"Rows in the fitting slice before the cap: "
            f"{_fmt_int(sampling['train_rows_before_sample'])}. "
            f"Validation rows: {_fmt_int(model['val_rows'])} "
            f"(sampled: {sampling['val_sampled']}). "
            f"Test rows: {_fmt_int(model['test_rows'])} (not sampled)."
        ),
        "",
        "## Rules",
        "",
        (
            f"Window {context['thresholds']['window']}. "
            f"Vertical scan: at least {context['thresholds']['vertical_min_ports']} "
            f"distinct destination ports to one destination. "
            f"Horizontal scan: at least {context['thresholds']['horizontal_min_hosts']} "
            f"distinct destinations on one port. "
            f"Authentication burst: at least {context['thresholds']['brute_min_flows']} "
            f"flows to an authentication port or service."
        ),
        "",
        "Flow-level scores on the full curated table:",
        "",
        *_rule_table(context["rules_full"]),
        "",
        "The same rules scored only on the time-held-out flows (rules were re-run on that slice):",
        "",
        *_rule_table(context["rules_test"]),
        "",
        (
            f"Reconnaissance flows in the holdout: {_fmt_int(recon['flows'])}. "
            f"Recall of either scan rule against those flows: {_fmt(recon['either_scan_recall'])}. "
            f"Authentication-burst recall against holdout attack flows that already touch "
            f"an authentication port or service: "
            f"{_fmt(context['rules_test']['brute_force_recall_on_auth_attacks'])} "
            f"(denominator {_fmt_int(context['rules_test']['auth_attack_flows'])})."
        ),
        "",
        "Rule alerts are not a substitute for the flow-level model metrics. A rule can be "
        "precise on the windows it opens and still have low recall against every attack family.",
        "",
        "## Models",
        "",
        (
            f"Gradient boosting on the holdout: precision {_fmt(model['precision'])}, "
            f"recall {_fmt(model['recall'])}, F1 {_fmt(model['f1'])}, "
            f"ROC-AUC {_fmt(model['roc_auc'])}, "
            f"average precision {_fmt(model['average_precision'])}. "
            f"Decision threshold { _fmt(model['threshold']) } ({model['threshold_source']}). "
            f"At a fixed 0.5 probability the holdout F1 is {_fmt(model['f1_at_0_5'])}."
        ),
        "",
        (
            f"Confusion matrix [[tn, fp], [fn, tp]] = `{model['confusion_matrix']}`."
        ),
        "",
    ]
    if forest.get("status") == "fit":
        lines.extend(
            [
                (
                    f"Isolation forest, fit on {_fmt_int(forest['fit_rows'])} benign fitting flows "
                    f"(sampled: {forest['sampled']}): precision {_fmt(forest['precision'])}, "
                    f"recall {_fmt(forest['recall'])}, F1 {_fmt(forest['f1'])}, "
                    f"ROC-AUC {_fmt(forest['roc_auc'])}. "
                    f"{forest['threshold_source']}."
                ),
                "",
            ]
        )
    else:
        lines.extend([f"Isolation forest was not fit: {forest.get('reason', 'unknown')}.", ""])
    lines.extend(
        [
            "Highest-scoring holdout flows under the gradient boosting model. "
            "`is_attack` is ground truth for audit, not a model input.",
            "",
            "| Time (UTC) | Source | Destination | Port | Score | Label | Category |",
            "| --- | --- | --- | ---: | ---: | ---: | --- |",
        ]
    )
    for row in model["examples"]:
        lines.append(
            "| {time} | {src} | {dst} | {port} | {score} | {label} | {cat} |".format(
                time=row["event_time_utc"],
                src=row["src_ip"],
                dst=row["dst_ip"],
                port="" if row["dst_port"] is None else row["dst_port"],
                score=_fmt(row["score"]),
                label=row["is_attack"],
                cat=row["attack_category"],
            )
        )
    lines.extend(
        [
            "",
            "## Largest rule alerts",
            "",
            "The labeled-attack column counts ground-truth attack flows inside the window. "
            "The rule does not read that column in order to fire.",
            "",
            (
                "| Rule | Severity | Source | Destination | Port | Flows | "
                "Ports | Hosts | Labeled attacks |"
            ),
            "| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for row in context["top_alerts"]:
        lines.append(
            (
                "| {rule} | {sev} | {src} | {dst} | {port} | {flows} | "
                "{ports} | {hosts} | {labeled} |"
            ).format(
                rule=row["rule_id"],
                sev=row["severity"],
                src=row["src_ip"],
                dst=row["dst_ip"] or "",
                port="" if row["dst_port"] is None else row["dst_port"],
                flows=row["flow_count"],
                ports=row["distinct_ports"],
                hosts=row["distinct_dst_ips"],
                labeled=row["labeled_attack_flows"],
            )
        )
    lines.extend(
        [
            "",
            "## Figures",
            "",
            "![Attack categories](figures/attack_categories.png)",
            "",
            "![Hourly volume](figures/hourly_volume.png)",
            "",
            "![Rule alerts](figures/alerts_by_rule.png)",
            "",
            "![ROC](figures/roc.png)",
            "",
            "![Confusion matrix](figures/confusion_matrix.png)",
            "",
            "![F1 comparison](figures/f1_comparison.png)",
            "",
            "## Scope recorded for this run",
            "",
            (
                f"Spark {context['versions']['pyspark']} in local mode, "
                f"driver memory {context['driver_memory']}, "
                f"Python {context['versions']['python']}, "
                f"scikit-learn {context['versions']['sklearn']}. "
                f"Wall time {context['runtime_seconds']:.1f} seconds. "
                "This is a single-machine run, not a cluster benchmark."
            ),
            "",
            context["limitations"],
            "",
        ]
    )
    return "\n".join(lines)


def _html(context: dict) -> str:
    model = context["model"]
    cards = [
        ("Holdout precision", _fmt(model["precision"])),
        ("Holdout recall", _fmt(model["recall"])),
        ("Holdout F1", _fmt(model["f1"])),
        ("Holdout ROC-AUC", _fmt(model["roc_auc"])),
    ]
    card_html = "\n".join(
        f"<div class='card'><div class='k'>{html.escape(label)}</div>"
        f"<div class='v'>{html.escape(value)}</div></div>"
        for label, value in cards
    )
    figures = [
        ("attack_categories.png", "Flows by attack category"),
        ("hourly_volume.png", "Flow volume by hour"),
        ("alerts_by_rule.png", "Rule alerts"),
        ("roc.png", "ROC curves on the time holdout"),
        ("confusion_matrix.png", "Confusion matrix"),
        ("f1_comparison.png", "F1 on the time holdout"),
    ]
    figure_html = "\n".join(
        (
            f"<figure><img src='figures/{name}' alt='{html.escape(alt)}'>"
            f"<figcaption>{html.escape(alt)}</figcaption></figure>"
        )
        for name, alt in figures
    )
    body = html.escape(_markdown(context))
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Groundline detection report</title>
<style>
body {{ margin: 0; background: #f4f6f8; color: #1c2833;
  font: 16px/1.5 Palatino, Georgia, serif; }}
main {{ max-width: 920px; margin: 0 auto; padding: 32px 20px 64px; }}
h1 {{ font-weight: 500; letter-spacing: -0.02em; }}
.cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0 28px; }}
.card {{ background: white; border: 1px solid #d5dde5; padding: 12px 14px; }}
.k {{ color: #4d5b6a; font-size: 13px; font-family: "Source Sans 3", "Segoe UI", sans-serif; }}
.v {{ font-size: 28px; color: #1f4e79; }}
figure {{ margin: 18px 0; background: white; border: 1px solid #d5dde5; padding: 10px; }}
img {{ width: 100%; height: auto; }}
figcaption {{ color: #4d5b6a; font-size: 13px; font-family: "Segoe UI", sans-serif; }}
pre {{ white-space: pre-wrap; background: white; border: 1px solid #d5dde5;
  padding: 16px; font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 13px; }}
@media (max-width: 800px) {{ .cards {{ grid-template-columns: 1fr 1fr; }} }}
</style>
</head>
<body>
<main>
<h1>Groundline detection report</h1>
<p>Gradient boosting metrics below are from the time-held-out slice only.</p>
<section class="cards">{card_html}</section>
{figure_html}
<pre>{body}</pre>
</main>
</body>
</html>
"""


def render_report(context: dict, out_dir: Path) -> dict:
    """Write metrics.json, summary.md, summary.html, and figures. Returns the JSON payload."""
    out_dir.mkdir(parents=True, exist_ok=True)
    figures = out_dir / "figures"
    figures.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update(
        {
            "figure.facecolor": "white",
            "axes.facecolor": "white",
            "font.size": 11,
            "axes.titlesize": 13,
        }
    )
    _chart_categories(context, figures / "attack_categories.png")
    _chart_timeline(context, figures / "hourly_volume.png")
    _chart_alerts(context, figures / "alerts_by_rule.png")
    _chart_roc(context, figures / "roc.png")
    _chart_confusion(context, figures / "confusion_matrix.png")
    _chart_f1(context, figures / "f1_comparison.png")

    payload = _jsonable(context)
    # Curve points stay in the chart files. Keep the JSON reviewable.
    payload["model"].pop("roc", None)
    payload["model"].pop("pr", None)
    forest = payload["model"].get("isolation_forest", {})
    forest.pop("roc", None)

    (out_dir / "metrics.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    markdown = _markdown(context)
    (out_dir / "summary.md").write_text(markdown, encoding="utf-8")
    (out_dir / "summary.html").write_text(_html(context), encoding="utf-8")
    return payload
