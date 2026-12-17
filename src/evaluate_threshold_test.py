
import pandas as pd
import joblib

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix
)

# Load official test dataset
df = pd.read_csv("data/UNSW_NB15_testing-set.csv")

X_test = df.drop(columns=["id", "attack_cat", "label"])
y_test = df["label"]

# Load Experiment 2
model = joblib.load(
    "models/xgboost_tuned_experiment_2.joblib"
)

# Predict probabilities
probabilities = model.predict_proba(X_test)[:, 1]

# Compare two preselected thresholds
for threshold in [0.45, 0.50]:

    predictions = (probabilities >= threshold).astype(int)

    print(f"\n========== THRESHOLD {threshold} ==========")

    print("Accuracy:", accuracy_score(y_test, predictions))
    print("Precision:", precision_score(y_test, predictions))
    print("Recall:", recall_score(y_test, predictions))
    print("F1:", f1_score(y_test, predictions))
    print("ROC-AUC:", roc_auc_score(y_test, probabilities))

    print("Confusion Matrix:")
    print(confusion_matrix(y_test, predictions))

print("\nThreshold verification completed!")
