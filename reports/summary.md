# Groundline detection report

Generated 2026-11-29 02:05:25 UTC.

## Data

Curated table: 2,540,047 flows (321,283 labeled attacks, attack rate 0.1265) from UNSW-NB15_1.csv, UNSW-NB15_2.csv, UNSW-NB15_3.csv, UNSW-NB15_4.csv.
Input size 586,377,596 bytes. Rows read 2,540,047, corrupt 0, dropped 0.
Time span (Unix start time) 1421927377 to 1424262068. Distinct source addresses 43.

## Holdout

Test flows are those with `stime` at or above the 0.80 quantile (cutoff 1424247757.0). Validation is the latest portion of the remaining flows (cutoff 1424239415.0), and is used only to choose thresholds.
Gradient boosting was fit on 400,307 flows (attack rate 0.0925). Training sample applied: True. Rows in the fitting slice before the cap: 1,727,191. Validation rows: 150,047 (sampled: True). Test rows: 508,048 (not sampled).

## Rules

Window 60 seconds. Vertical scan: at least 20 distinct destination ports to one destination. Horizontal scan: at least 15 distinct destinations on one port. Authentication burst: at least 10 flows to an authentication port or service.

Flow-level scores on the full curated table:

| Rule | Alerts | Precision | Recall | F1 | Flagged flows |
| --- | ---: | ---: | ---: | ---: | ---: |
| vertical_port_scan | 853 | 0.0425 | 0.0036 | 0.0067 | 27,359 |
| horizontal_port_scan | 0 | n/a | 0.0000 | n/a | 0 |
| brute_force_auth | 907 | 0.1310 | 0.0193 | 0.0336 | 47,283 |
| any | — | 0.1000 | 0.0229 | 0.0373 | 73,580 |

The same rules scored only on the time-held-out flows (rules were re-run on that slice):

| Rule | Alerts | Precision | Recall | F1 | Flagged flows |
| --- | ---: | ---: | ---: | ---: | ---: |
| vertical_port_scan | 122 | 0.0168 | 0.0007 | 0.0014 | 4,218 |
| horizontal_port_scan | 0 | n/a | 0.0000 | n/a | 0 |
| brute_force_auth | 92 | 0.7076 | 0.0163 | 0.0319 | 2,288 |
| any | — | 0.2598 | 0.0171 | 0.0320 | 6,506 |

Reconnaissance flows in the holdout: 4,064. Recall of either scan rule against those flows: 0.0012. Authentication-burst recall against holdout attack flows that already touch an authentication port or service: 0.3091 (denominator 4,920).

Rule alerts are not a substitute for the flow-level model metrics. A rule can be precise on the windows it opens and still have low recall against every attack family.

## Models

Gradient boosting on the holdout: precision 0.9892, recall 0.9579, F1 0.9733, ROC-AUC 0.9995, average precision 0.9981. Decision threshold 0.9302 (validation F1, threshold frozen before test scoring). At a fixed 0.5 probability the holdout F1 is 0.9561.

Confusion matrix [[tn, fp], [fn, tp]] = `[[407890, 1040], [4177, 94941]]`.

Isolation forest, fit on 80,000 benign fitting flows (sampled: True): precision 0.7270, recall 0.9613, F1 0.8279, ROC-AUC 0.9347. validation F1 on the negated decision function.

Highest-scoring holdout flows under the gradient boosting model. `is_attack` is ground truth for audit, not a model input.

| Time (UTC) | Source | Destination | Port | Score | Label | Category |
| --- | --- | --- | ---: | ---: | ---: | --- |
| 2015-02-18 12:11:16 UTC | 175.45.176.0 | 149.171.126.19 | 53 | 1.0000 | 1 | Exploits |
| 2015-02-18 09:49:04 UTC | 175.45.176.1 | 149.171.126.14 | 53 | 1.0000 | 1 | Generic |
| 2015-02-18 09:49:04 UTC | 175.45.176.1 | 149.171.126.14 | 53 | 1.0000 | 1 | Generic |
| 2015-02-18 10:17:20 UTC | 175.45.176.1 | 149.171.126.14 | 53 | 1.0000 | 1 | Generic |
| 2015-02-18 08:25:47 UTC | 175.45.176.3 | 149.171.126.15 | 53 | 1.0000 | 1 | Generic |
| 2015-02-18 09:49:04 UTC | 175.45.176.1 | 149.171.126.14 | 53 | 1.0000 | 1 | Generic |
| 2015-02-18 09:49:04 UTC | 175.45.176.1 | 149.171.126.14 | 53 | 1.0000 | 1 | Generic |
| 2015-02-18 09:49:04 UTC | 175.45.176.1 | 149.171.126.14 | 53 | 1.0000 | 1 | Generic |
| 2015-02-18 09:49:04 UTC | 175.45.176.1 | 149.171.126.14 | 53 | 1.0000 | 1 | Generic |
| 2015-02-18 09:49:04 UTC | 175.45.176.1 | 149.171.126.14 | 53 | 1.0000 | 1 | Generic |
| 2015-02-18 09:49:04 UTC | 175.45.176.1 | 149.171.126.14 | 53 | 1.0000 | 1 | Generic |
| 2015-02-18 09:49:04 UTC | 175.45.176.1 | 149.171.126.14 | 53 | 1.0000 | 1 | Generic |

## Largest rule alerts

The labeled-attack column counts ground-truth attack flows inside the window. The rule does not read that column in order to fire.

| Rule | Severity | Source | Destination | Port | Flows | Ports | Hosts | Labeled attacks |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| vertical_port_scan | high | 175.45.176.3 | 149.171.126.15 |  | 391 | 118 | 1 | 274 |
| vertical_port_scan | high | 175.45.176.3 | 149.171.126.15 |  | 354 | 82 | 1 | 273 |
| vertical_port_scan | high | 175.45.176.3 | 149.171.126.15 |  | 331 | 98 | 1 | 235 |
| vertical_port_scan | medium | 175.45.176.3 | 149.171.126.15 |  | 329 | 57 | 1 | 275 |
| vertical_port_scan | high | 175.45.176.3 | 149.171.126.19 |  | 193 | 192 | 1 | 4 |
| vertical_port_scan | high | 175.45.176.1 | 149.171.126.17 |  | 177 | 109 | 1 | 3 |
| vertical_port_scan | high | 175.45.176.1 | 149.171.126.16 |  | 174 | 95 | 1 | 1 |
| vertical_port_scan | medium | 59.166.0.7 | 149.171.126.8 |  | 166 | 21 | 1 | 0 |
| vertical_port_scan | high | 175.45.176.1 | 149.171.126.17 |  | 163 | 88 | 1 | 2 |
| vertical_port_scan | medium | 59.166.0.2 | 149.171.126.2 |  | 163 | 22 | 1 | 0 |
| vertical_port_scan | high | 175.45.176.2 | 149.171.126.11 |  | 161 | 161 | 1 | 1 |
| vertical_port_scan | medium | 59.166.0.8 | 149.171.126.6 |  | 157 | 22 | 1 | 0 |
| vertical_port_scan | high | 175.45.176.3 | 149.171.126.19 |  | 156 | 154 | 1 | 4 |
| vertical_port_scan | high | 175.45.176.3 | 149.171.126.16 |  | 146 | 146 | 1 | 2 |
| vertical_port_scan | high | 175.45.176.3 | 149.171.126.16 |  | 140 | 140 | 1 | 0 |
| vertical_port_scan | high | 175.45.176.1 | 149.171.126.17 |  | 138 | 96 | 1 | 1 |
| vertical_port_scan | medium | 59.166.0.8 | 149.171.126.0 |  | 137 | 20 | 1 | 0 |
| vertical_port_scan | medium | 59.166.0.7 | 149.171.126.5 |  | 121 | 20 | 1 | 0 |
| vertical_port_scan | high | 175.45.176.1 | 149.171.126.16 |  | 117 | 83 | 1 | 1 |
| vertical_port_scan | high | 175.45.176.1 | 149.171.126.16 |  | 112 | 68 | 1 | 3 |
| vertical_port_scan | medium | 175.45.176.1 | 149.171.126.17 |  | 112 | 51 | 1 | 1 |
| vertical_port_scan | medium | 59.166.0.9 | 149.171.126.7 |  | 112 | 22 | 1 | 0 |
| vertical_port_scan | medium | 59.166.0.0 | 149.171.126.9 |  | 111 | 20 | 1 | 0 |
| vertical_port_scan | high | 175.45.176.2 | 149.171.126.11 |  | 110 | 110 | 1 | 2 |
| vertical_port_scan | high | 175.45.176.2 | 149.171.126.11 |  | 106 | 105 | 1 | 2 |
| vertical_port_scan | high | 175.45.176.1 | 149.171.126.16 |  | 102 | 73 | 1 | 2 |
| vertical_port_scan | medium | 59.166.0.1 | 149.171.126.6 |  | 95 | 22 | 1 | 0 |
| vertical_port_scan | medium | 59.166.0.2 | 149.171.126.3 |  | 87 | 20 | 1 | 0 |
| vertical_port_scan | high | 175.45.176.2 | 149.171.126.18 |  | 84 | 84 | 1 | 1 |
| vertical_port_scan | high | 175.45.176.2 | 149.171.126.18 |  | 80 | 80 | 1 | 2 |

## Figures

![Attack categories](figures/attack_categories.png)

![Hourly volume](figures/hourly_volume.png)

![Rule alerts](figures/alerts_by_rule.png)

![ROC](figures/roc.png)

![Confusion matrix](figures/confusion_matrix.png)

![F1 comparison](figures/f1_comparison.png)

## Scope recorded for this run

Spark 3.5.10 in local mode, driver memory 2g, Python 3.12.3, scikit-learn 1.9.1. Wall time 127.9 seconds. This is a single-machine run, not a cluster benchmark.

Rule thresholds are round operational cutoffs. They were not searched against labels. This capture has only a few dozen addresses, so a horizontal scan of 15 destinations inside 60 seconds may never occur; a zero count is a result, not a missing rule. Flow-level rule recall against every attack label stays low because most labeled attacks are not scans or password guessing. The gradient boosting threshold was chosen on a later slice of the training period and then frozen. Source and destination TTL were left out of the model: the traffic generator often stamps attack flows with a distinctive TTL. Author-computed ct_* counts were left out as well. The published UNSW-NB15 train/test files were not used; those files are rebalanced and have no addresses. Metrics are for this single-machine local-Spark run. They are not a detection rate for a spacecraft, a ground station, or any other operational network.
