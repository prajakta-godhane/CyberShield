# UNSW-NB15 model comparison

Both artifacts are 42-feature classifiers scored on the same 82,332 records in the official UNSW-NB15 testing split. Thresholds were selected using separate validation data; the report's fixed-threshold curve is descriptive only. These metrics describe dataset performance, not local network performance.

| Model | Threshold | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Random Forest (active) | 0.8121 | 92.78% | 96.80% | 89.85% | 93.20% | 98.41% | 3.64% |
| XGBoost candidate | 0.9079 | 93.03% | 95.90% | 91.23% | 93.51% | 98.34% | 4.78% |

XGBoost improves test recall by about 1.38 percentage points and F1 by about 0.31 points. The active Random Forest lowers test false-positive rate by about 1.14 points and improves precision by about 0.90 points. Since reducing spurious alerts is a stated product priority, Random Forest remains the active model pending independent local validation.

## Attack-category recall

| UNSW-NB15 category | Test samples | Random Forest | XGBoost |
| --- | ---: | ---: | ---: |
| Analysis | 677 | 91.58% | 91.58% |
| Backdoor | 583 | 98.97% | 98.11% |
| DoS | 4,089 | 96.77% | 97.21% |
| Exploits | 11,132 | 95.45% | 96.39% |
| Fuzzers | 6,062 | 39.26% | 46.37% |
| Generic | 18,871 | 99.71% | 99.76% |
| Reconnaissance | 3,496 | 96.82% | 98.60% |
| Shellcode | 378 | 87.04% | 88.36% |
| Worms | 44 | 95.45% | 95.45% |

Fuzzers is a major weakness for both. Worms has only 44 test examples, so its recall estimate is especially uncertain. Per-class recall is diagnostic and should be read alongside sample counts and confidence intervals.

## Fixed threshold trade-off points

These are preselected score cutoffs evaluated on the held-out test split, not thresholds selected from its labels. For example, at cutoff 0.90, Random Forest has 0.76% FPR and 84.53% recall; XGBoost has 5.20% FPR and 91.51% recall. The active thresholds were selected separately on validation data targeting 1% FPR, yet their held-out FPRs are 3.64% and 4.78% respectively. This gap shows why validation targets do not guarantee deployment results and why local labels are required.

Full results and all threshold points are in [`same_split_evaluation.json`](same_split_evaluation.json).
