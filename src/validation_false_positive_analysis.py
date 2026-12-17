
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split

# Load dataset
df = pd.read_csv("data/UNSW_NB15_training-set.csv")

X = df.drop(columns=["id", "attack_cat", "label"])
y = df["label"]

# Recreate the same validation split
X_train, X_val, y_train, y_val = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# Load models
baseline = joblib.load("models/xgboost_pipeline.joblib")
experiment_2 = joblib.load(
    "models/xgboost_tuned_experiment_2.joblib"
)

# Predict probabilities
baseline_prob = baseline.predict_proba(X_val)[:, 1]
experiment_prob = experiment_2.predict_proba(X_val)[:, 1]

baseline_pred = (baseline_prob >= 0.5).astype(int)
experiment_pred = (experiment_prob >= 0.5).astype(int)

# Select actual normal records incorrectly flagged as attacks
fp_baseline = (y_val.to_numpy() == 0) & (baseline_pred == 1)
fp_experiment = (y_val.to_numpy() == 0) & (experiment_pred == 1)

# Compare results
print("Baseline false positives:", fp_baseline.sum())
print("Experiment 2 false positives:", fp_experiment.sum())

print(
    "False positives in both models:",
    (fp_baseline & fp_experiment).sum()
)

print(
    "Only baseline flagged:",
    (fp_baseline & ~fp_experiment).sum()
)

print(
    "Only Experiment 2 flagged:",
    (~fp_baseline & fp_experiment).sum()
)

# Save incorrectly flagged normal records
results = X_val.copy()

results["actual_label"] = y_val.to_numpy()
results["baseline_probability"] = baseline_prob
results["experiment_2_probability"] = experiment_prob
results["baseline_prediction"] = baseline_pred
results["experiment_2_prediction"] = experiment_pred

results[fp_baseline | fp_experiment].to_csv(
    "models/validation_false_positives.csv",
    index=False
)

print("\nAnalysis saved successfully!")
