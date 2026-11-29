# Groundline

Groundline is a reproducible network-flow detection pipeline. It ingests the full UNSW-NB15 CSV release with PySpark, writes date-partitioned Parquet, applies fixed rules for port scans and authentication bursts, and scores a gradient-boosting classifier and an isolation forest on a later time slice that was not used for fitting or threshold selection.

Xavier Frederick built it as a portfolio piece while completing a Doctor of Computer Science (Big Data Analytics), aimed at space and aerospace cybersecurity manager roles. [NIST IR 8401](https://doi.org/10.6028/NIST.IR.8401) applies the Cybersecurity Framework to the satellite ground segment: command, control, and the terrestrial networks around them. This repository does not analyze spacecraft telemetry, ranging, or bus traffic. Public flow data at that fidelity is not what this dataset is. The work is the ground-segment shape of the problem: normalize flow records, keep a human-readable rule layer, and publish model metrics that survive a time holdout.

The numbers below are from one local-mode run on 29 November 2026. Unrounded values are in [`reports/metrics.json`](reports/metrics.json). Nothing here is an operational detection rate.

## Architecture

```mermaid
flowchart LR
  csv["UNSW-NB15 CSV files"] --> ingest["PySpark ingest"]
  ingest --> parquet["Parquet partitioned by event_date"]
  parquet --> rules["Rules: vertical scan, horizontal scan, auth burst"]
  parquet --> ml["HistGradientBoosting and IsolationForest"]
  rules --> alerts["Alert rows and flow-level scores"]
  ml --> alerts
  alerts --> report["reports/summary.md and summary.html"]
```

PySpark runs in local mode and owns ingest, normalization, windowed rules, and the Parquet write. scikit-learn owns the two models. Histogram gradient boosting is a tabular classifier with a straightforward probability; fitting it in the driver process, after Spark has written the feature table and exited, keeps the holdout metrics easy to audit. Spark is stopped before training so the JVM is not holding the feature table at the same time as the Python model.

## Dataset

The pipeline downloads the four headerless UNSW-NB15 CSV files. They are not committed.

| | |
| --- | --- |
| Dataset | UNSW-NB15, Cyber Range Lab, UNSW Canberra |
| Files | `UNSW-NB15_1.csv` through `UNSW-NB15_4.csv` |
| Rows in this run | 2,540,047 flows, 0 corrupt, 0 dropped |
| On-disk size | 586,377,596 bytes |
| Attacks | 321,283 (attack rate 0.1265) |
| Addresses | 43 source, 47 destination |
| UTC dates in the Parquet partitions | 2015-01-22, 2015-01-23, 2015-02-18 |
| Copy downloaded | Fu, 2023, Zenodo [10.5281/zenodo.10140548](https://doi.org/10.5281/zenodo.10140548) |
| License of that copy | CC BY 4.0 |
| Checksums | MD5 pins in `src/groundline/dataset.py` |

Original description and feature list: [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset). Cite Moustafa and Slay (2015, 2016) when you use the data. The Zenodo upload is a redistribution of those CSV files under CC BY 4.0; this repo credits both the original authors and that copy. The files have no header row. Column order is the published 49-field layout, normalized to snake_case on ingest.

The often-cited `UNSW_NB15_training-set.csv` and `UNSW_NB15_testing-set.csv` are a smaller, rebalanced extract and do not carry IP addresses. This project does not use them. Rules need a source address and a start time, which only the full files have.

Attack categories in this run: Normal 2,218,764; Generic 215,481; Exploits 44,525; Fuzzers 24,246; DoS 16,353; Reconnaissance 13,987; Analysis 2,677; Backdoor 2,329 (the raw label `Backdoors` is folded in); Shellcode 1,511; Worms 174.

## Quickstart

Java 17 or newer and Python 3.11 or newer. This run used Python 3.12.3, OpenJDK 21, PySpark 3.5.10, and scikit-learn 1.9.1.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
make test          # fixture only, no download; prints coverage
make download      # Zenodo, about 560 MB, checksummed
make run           # ingest, rules, models, reports/
```

`make run` writes:

- `data/curated/flows/` Parquet partitioned by `event_date` (not committed)
- `data/curated/alerts/` rule alerts (not committed)
- `reports/summary.md`, `reports/summary.html`, `reports/metrics.json`, and `reports/figures/`

Useful flags: `--input`, `--max-train-rows`, `--window`, `--vertical-min-ports`, `--horizontal-min-hosts`, `--brute-min-flows`, `--driver-memory`. Defaults are the values used for the results below. `--input` reads a headerless CSV instead of the four files in `data/raw` (repeat it for more than one file).

Tests never download the CSVs. They use `tests/fixtures/unsw_nb15_sample.csv`, a headerless stand-in with crafted scan and authentication bursts plus one short row and one over-wide row.

An optional image that runs the fixture tests:

```bash
docker build -t groundline .
docker run --rm groundline
```

## Results from this run

Wall time 127.9 seconds. Spark local mode, driver memory 2g, one machine. That is the scale that was tested: 2.54 million flows and 586 MB of CSV, not a cluster and not a stream.

Holdout definition: a flow is test when `stime` is at or above the 0.80 quantile of `stime` (cutoff `1424247757`). Validation is the latest 15 percent of the remaining flows (cutoff `1424239415`) and is used only to pick a decision threshold. The fitting slice before sampling was 1,727,191 flows. A label-stratified sample of 400,307 (seed 42) was actually fit. Validation was a stratified sample of 150,047 from 304,808. The test slice was not sampled: 508,048 flows, attack rate 0.1951. The fitting slice attack rate was 0.0925, so the holdout is a later and more attack-heavy part of the capture.

### Rules

Window is 60 seconds, tumbling, aligned to the Unix epoch. Thresholds were chosen as round cutoffs and were not searched against labels.

| Rule | MITRE | Fires when | Alerts on all flows | Holdout precision | Holdout recall | Holdout F1 |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Vertical port scan | T1046 Network Service Discovery | one source, one destination, at least 20 destination ports | 853 | 0.0168 | 0.0007 | 0.0014 |
| Horizontal port scan | T1046 | one source, one port, at least 15 destinations | 0 | n/a | 0 | n/a |
| Authentication burst | T1110.001 Password Guessing | one source, one destination, at least 10 flows to an auth port or service | 907 | 0.7076 | 0.0163 | 0.0319 |
| Any rule |  | union of the three |  | 0.2598 | 0.0171 | 0.0320 |

Holdout rule metrics were computed by running the rules again on the holdout flows only. Precision and recall are flow-level against the binary attack label. That denominator includes DoS, exploits, worms, and everything else, so a scan rule is not supposed to score a high recall. Two narrower checks on the holdout:

- Of 4,064 Reconnaissance flows, either scan rule covered 0.0012.
- Of 4,920 attack flows that already touch an authentication port or service, the burst rule covered 0.3091.

The horizontal rule is implemented and the fixture test shows it fires. On this capture it produced no alerts. The entire dataset has 47 destination addresses, and no source reached 15 of them inside one 60-second window at the preset threshold.

Vertical-scan alerts do occur. Several of the largest windows are from `175.45.176.3` to `149.171.126.15` with 57 to 192 distinct ports. Some of those windows are mostly labeled attacks; at least one large window (`59.166.0.7`, 21 ports, 166 flows) contains no labeled attack. Across the holdout the vertical rule's precision is 0.0168. It is a noisy screen on this lab, not a precise detector.

### Models

Positive class is attack (`label = 1`). Features are flow-intrinsic: durations, byte and packet counts, loads, jitter, TCP timing, window sizes, destination port, and grouped protocol, service, and state. The feature list is `MODEL_FEATURES` in `src/groundline/schema.py`.

Not used as features: source and destination addresses, source port, the label, the attack category, the author-computed `ct_*` connection counts, and source and destination TTL. Categorical levels are fit on the fitting slice only. Unknown levels at score time become an explicit missing code.

| Model | Fit population | Precision | Recall | F1 | ROC-AUC | Average precision |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| HistGradientBoosting | 400,307 stratified fitting flows | 0.9892 | 0.9579 | 0.9733 | 0.9995 | 0.9981 |
| Isolation forest | 80,000 benign fitting flows | 0.7270 | 0.9613 | 0.8279 | 0.9347 | 0.6313 |

Gradient boosting confusion matrix on the 508,048 holdout flows, `[[tn, fp], [fn, tp]]`:

```text
[[407890, 1040], [4177, 94941]]
```

The operating threshold is 0.9302, chosen by maximizing F1 on the validation slice and then frozen. At a fixed probability of 0.5 the same holdout is precision 0.9170, recall 0.9987, F1 0.9561. Validation F1 at the chosen threshold was 0.9723. The booster stopped at 186 iterations.

The isolation forest is fit only on benign flows, then the threshold on its negated decision function is chosen the same way on validation. It flags more benign traffic (35,777 false positives against 1,040 for the booster).

An earlier fit of this same split that put `sttl` and `dttl` back in reached holdout ROC-AUC 0.99955, precision 0.9902, recall 0.9579, F1 0.9738. The committed fit, without TTL, is ROC-AUC 0.99952. Dropping TTL did not move the booster in any way that matters. The forest did move: ROC-AUC 0.9568 with TTL, 0.9347 without. Both fits are real. The committed model is the one without TTL. The earlier metrics file is [`reports/sensitivity-with-ttl.json`](reports/sensitivity-with-ttl.json).

Charts from this run:

![Holdout ROC](reports/figures/roc.png)

![Confusion matrix](reports/figures/confusion_matrix.png)

![Rule alerts](reports/figures/alerts_by_rule.png)

![Hourly volume](reports/figures/hourly_volume.png)

The full write-up, including the largest alert windows, is [`reports/summary.md`](reports/summary.md) and [`reports/summary.html`](reports/summary.html).

## Scope and limitations

Tested scale is the paragraph above: 2,540,047 flows, 586,377,596 bytes of CSV, local Spark, driver memory 2g, 127.9 seconds. There is no multi-node run, no streaming deployment, and no claim about behavior past this file set.

UNSW-NB15 is a 2015 lab capture. The IXIA PerfectStorm tool generated the attacks and mixed them with background on a small address plan (43 sources, 47 destinations in this run). Fan-out rules mean something different here than they would on a ground station or a campus with thousands of hosts. The horizontal rule's zero count is the clearest example.

The holdout ROC-AUC of 0.9995 is a property of this capture, not a forecast. Excluding TTL and the author `ct_*` aggregates was deliberate, and the booster stayed near the top of the ROC chart anyway. Flow statistics in this dataset separate synthetic attacks from background more cleanly than live traffic usually does. Do not quote 0.9995 as a false-positive rate for a SOC. The rule table is the better picture of what a fixed behavioral control actually did: the authentication burst is the only rule with holdout precision above 0.5, and it still misses most attacks because it is not trying to catch them.

The time split is a quantile of flow start times, not "the last 20 percent of the clock." Attack rate rises from 0.0925 in the fitting slice to 0.1951 in the test slice. Thresholds were not retuned on the test slice. The fitting and validation rows are stratified samples; the test rows are the full tail.

Other dataset handling that affects interpretation:

- Empty `attack_cat` on benign rows is stored as `Normal`. `Backdoors` is stored as `Backdoor`.
- A rule's `labeled_attack_flows` column is ground truth for review. The firing condition does not read it.
- Rule precision is undefined when a rule flags nothing. That is what `n/a` means for the horizontal rule.
- Authentication ports and service names are a fixed heuristic (FTP, SSH, Telnet, SMTP, POP3, IMAP, LDAP, and a short port list). A flow to port 22 is not proof of a login attempt.
- No identity, asset, or mission context is joined. There is no spacecraft bus, no command-link, and no ground-station log source in the files.

## Tests and CI

`make test` runs pytest with a coverage report. `make lint` runs Ruff. GitHub Actions (`.github/workflows/ci.yml`) installs Java 21 and Python 3.12 and runs both. The job does not download UNSW-NB15. Tests read `tests/fixtures/unsw_nb15_sample.csv`, or smaller headerless files the test writes itself. `python -m groundline run --input tests/fixtures/unsw_nb15_sample.csv` is the offline end-to-end check.

This run collected 72 tests. Line coverage of `groundline` was 98.78% (the coverage table rounds that to 99%). CI fails if coverage drops below 90%.

What the tests check:

- Ingest of short rows, over-wide rows, blank identities, bad timestamps, and illegal labels, with the fixture's hand-counted totals (162 kept flows, 2 corrupt, 3 dropped) and a UTC `event_date` partition
- Category cleanup, non-finite and blank numerics, auth-port and auth-service flags, and byte, packet, and log features checked against the formulas
- The model matrix is exactly `MODEL_FEATURES`. Addresses, the source port, labels, the attack category, TTL, and `ct_*` counts stay out, including when those columns are the only ones that separate the classes
- Each rule below, at, and above its default threshold, the high-severity multiple, the epoch-aligned window boundary, and a hand-computed confusion matrix for `score_rules`
- The time split puts every flow in one slice, fit and test do not share a `stime`, and the decision threshold does not move when the test labels are flipped
- Precision, recall, and F1 against hand-computed counts, plus property checks (Hypothesis) over `prf_from_counts`, the validation threshold grid, and the MD5 helper
- The report writer: Markdown, escaped HTML, metrics JSON, and figures, including an empty chart and a skipped isolation forest
- The download command's checksum skip, match, and mismatch paths, using a stand-in for curl so the test stays offline

## Layout

```text
src/groundline/    ingest, rules, models, report, CLI
tests/fixtures/    headerless sample used by pytest
reports/           metrics and charts from the run documented above
data/              downloaded CSV, Parquet, and Spark spill (gitignored)
```

CLI entry point: `python -m groundline download` and `python -m groundline run`.

## References

- Moustafa, N., and Slay, J. (2015). UNSW-NB15: a comprehensive data set for network intrusion detection systems. Military Communications and Information Systems Conference (MilCIS).
- Moustafa, N., and Slay, J. (2016). The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 data set and the comparison with the KDD99 data set. Information Security Journal: A Global Perspective, 25(1–3), 18–31.
- Fu. (2023). UNSW-NB15 [Data set]. Zenodo. https://doi.org/10.5281/zenodo.10140548
- Lightman, S., Suloway, T., and Brule, J. (2022). Satellite Ground Segment: Applying the Cybersecurity Framework to Satellite Command and Control. NIST IR 8401. https://doi.org/10.6028/NIST.IR.8401
- MITRE ATT&CK T1046 Network Service Discovery; T1110.001 Password Guessing.
