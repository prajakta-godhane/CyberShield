# Model evaluation and production gate

**Current live artifact:** `cybershield_live_model_v1.joblib` — Random Forest, 42 UNSW-NB15 features, threshold 0.8121. The API is running it for live flow scoring.

## Candidate comparison

The project has two distinct UNSW-NB15 evaluation paths. Their metrics should not be combined because they use different test files and data preparation.

| Model / evaluation | Accuracy | Precision | Recall | F1 | False positive rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| Active Random Forest, reduced official test split | 92.78% | 96.80% | 89.85% | 0.932 | 3.64% |
| 42-feature XGBoost, reduced official test split | 93.03% | 95.90% | 91.23% | 0.935 | 4.78% |
| Active Random Forest, raw file 4 | 98.00% | 99.45% | 90.60% | 0.948 | 0.13% |
| 42-feature XGBoost, raw file 4 | 99.02% | 98.88% | 96.24% | 0.975 | 0.28% |
| Full-raw XGBoost candidate, raw file 4 | 98.50% | 93.35% | 99.69% | 0.964 | 1.80% |
| HistGradientBoosting candidate, raw file 4 | 98.54% | 93.54% | 99.66% | 0.965 | 1.74% |

The full-raw XGBoost candidate trained on 2,100,003 records from raw files 1-3. The HistGradientBoosting candidate used a stratified 600,000-row sample of those files and native categorical fields. Both thresholds were selected on separate validation slices for a 1% false-positive-rate target. Raw file 4 (440,044 rows) was used as their held-out evaluation. Candidate artifacts and reports are in `candidate_comparison/`.

## Live score screen

On one recent sample of 311 captured flows with no ground-truth labels, the active Random Forest crossed its threshold on 24 flows (7.7%), the reduced-split XGBoost on 198 (63.7%), Extra Trees on 54 (17.4%), full-raw XGBoost on 250 (80.4%), and HistGradientBoosting on 247 (79.4%). This is a score-volume comparison only; it cannot determine which predictions are correct. XGBoost had the best F1 on raw file 4, while Random Forest produces far fewer threshold crossings on the unlabeled local sample. The active Random Forest is retained for lower alert volume, not because its live accuracy has been proven superior. No candidate is safe to promote based on unlabeled local traffic alone.

## What remains before deployment

- Collect representative local captures and record independent analyst labels or known outcomes from authorized tests. The new Model validation page records labels with reviewer, evidence notes, model version, and feature-pipeline version; only latest, non-inconclusive labels matching the active scoring versions enter local metrics. The page reports accuracy, false-positive rate, recall, and Wilson 95% confidence intervals. No local independently labeled sample currently exists, so local accuracy and FPR remain unmeasured.
- Investigate input-domain drift before promoting scores. In an exploratory sample of 367 recent model-ready live flows, 172 (46.9%) had at least one feature outside the UNSW training min/max or an unseen category. After the timing correction, 62 of the latest 100 stored flow rows were withheld, 18 were scored, and 20 did not have enough fields to score. `swin` and `dwin` remain the dominant mismatch: UNSW training values top out at 255, while live Argus values reached 4,194,240 and 536,862,720 in that sample. These are feature-definition mismatches, not evidence of attacks; those outputs remain withheld as `needs_review` until the feature mapping is independently reconciled.
- Corrected an Argus 5.0.4 live extractor unit mismatch in `sinpkt`, `dinpkt`, `sjit`, and `djit`: pcap timestamp comparison showed these fields were about 1,000 times larger than the corresponding millisecond intervals. They are converted by 0.001 before generating the 42-feature input. `tcprtt`, `synack`, and `ackdat` remain unchanged because local pcap comparisons showed they were already in seconds. The extractor now records pipeline version `2.0.0`.
- Calibrate scores and choose the alert operating point on labeled local validation data. Evaluate once on a separate frozen holdout.
- Run sustained integration, load, recovery, database retention, authentication, and privacy checks with multiple registered devices.
- Deploy only after the live test demonstrates an acceptable false-positive rate and attack recall under agreed operating requirements.

The local review-metrics gate currently requires at least 1,000 independently reviewed benign and 100 malicious flows, a false-positive-rate upper 95% confidence bound no greater than 2%, and recall lower 95% confidence bound at least 90%. Passing that local gate still does not set `production_ready`; a frozen representative holdout and the other deployment checks remain mandatory.

## Alert count interpretation

The alert table contains threshold-crossing flow predictions, not individual packets. Every row in that table says Attack because Normal and unscored flows belong in Network Activity. The original missing-outcome cause was an older ingestion path that saved an alert row but did not write the prediction back into its source flow's JSON. On 17 December 2026, 117 source-linked flow outcomes were backfilled from their saved alert score, threshold, and model metadata; a dry run confirmed one-to-one source-flow links before the additive update. The remaining one historical alert has no source flow ID and cannot be linked safely. The 207 later alerts have no missing outcomes, confirming the current ingestion path persists them. At the latest integrity check, there were 325 alert records and 2,891 scored flows (324 Attack, 2,567 Normal). Scores are uncalibrated model outputs, not probabilities of compromise or confirmed incidents.
