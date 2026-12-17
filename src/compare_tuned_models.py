
import pandas as pd
import numpy as np
import joblib

from sklearn.model_selection import train_test_split
from sklearn.metrics import confusion_matrix, classification_report

# Load training dataset
df = pd.read_csv("data/UNSW_NB15_training-set.csv")

X = df.drop(columns=["id", "attack_cat", "label"])
y = df["label"]

# Keep attack categories for Fuzzers analysis
categories = df["attack_cat"]

# Same validation split used in previous experiments
X_train, X_val, y_train, y_val, cat_train, cat_val = train_test_split(
    X,
    y,
    categories,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# Load models
baseline = joblib.load("models/xgboost_pipeline.joblib")
experiment_2 = joblib.load("models/xgboost_tuned_experiment_2.joblib")

# Generate predictions
baseline_pred = baseline.predict(X_val)
experiment_2_pred = experiment_2.predict(X_val)

# Identify Fuzzers records
fuzzer_mask = (cat_val == "Fuzzers").to_numpy()

# Compare results
for name, predictions in [
    ("Baseline", baseline_pred),
    ("Experiment 2", experiment_2_pred)
]:
    tn, fp, fn, tp = confusion_matrix(
        y_val, predictions, labels=[0, 1]
    ).ravel()

    fuzzer_total = fuzzer_mask.sum()
    fuzzer_detected = np.sum(predictions[fuzzer_mask] == 1)

    print(f"\n========== {name} ==========")
    print("Accuracy:", round(np.mean(predictions == y_val), 4))
    print("False Positives:", fp)
    print("False Negatives:", fn)
    print("Fuzzers detected:", fuzzer_detected)
    print("Total Fuzzers:", fuzzer_total)
    print(
        "Fuzzers Recall:",
        round(fuzzer_detected / fuzzer_total, 4)
    )

# Find records where predictions differ
changed = baseline_pred != experiment_2_pred

print("\n========== MODEL DIFFERENCES ==========")
print("Total changed predictions:", changed.sum())

print(
    "Baseline missed, Experiment 2 detected:",
    np.sum((baseline_pred == 0) & (experiment_2_pred == 1))
)

print(
    "Baseline detected, Experiment 2 missed:",
    np.sum((baseline_pred == 1) & (experiment_2_pred == 0))
)

# Fuzzers-specific differences
print("\n========== FUZZERS DIFFERENCES ==========")

print(
    "Fuzzers newly detected:",
    np.sum(
        fuzzer_mask &
        (baseline_pred == 0) &
        (experiment_2_pred == 1)
    )
)

print(
    "Fuzzers newly missed:",
    np.sum(
        fuzzer_mask &
        (baseline_pred == 1) &
        (experiment_2_pred == 0)
    )
)
