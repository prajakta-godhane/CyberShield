
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

# Load dataset
df = pd.read_csv("data/UNSW_NB15_training-set.csv")

X = df.drop(columns=["id", "attack_cat", "label"])
y = df["label"]

# Same validation split
X_train, X_val, y_train, y_val = train_test_split(
    X, y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# Load Experiment 2
model = joblib.load(
    "models/xgboost_tuned_experiment_2.joblib"
)

# Get attack probabilities
probabilities = model.predict_proba(X_val)[:, 1]

# Test different thresholds
thresholds = [0.30, 0.40, 0.45, 0.50, 0.55, 0.60, 0.65, 0.70]

results = []

for threshold in thresholds:

    predictions = (probabilities >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_val, predictions
    ).ravel()

    results.append({
        "Threshold": threshold,
        "Accuracy": accuracy_score(y_val, predictions),
        "Precision": precision_score(y_val, predictions),
        "Recall": recall_score(y_val, predictions),
        "F1": f1_score(y_val, predictions),
        "False Positives": fp,
        "False Negatives": fn
    })

results_df = pd.DataFrame(results)

print("\n========== THRESHOLD COMPARISON ==========")
print(results_df.round(4).to_string(index=False))

results_df.to_csv(
    "models/threshold_optimisation_results.csv",
    index=False
)

print("\nResults saved successfully!")
