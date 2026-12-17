
import pandas as pd
import joblib

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report
)

# Load official test dataset
df = pd.read_csv("data/UNSW_NB15_testing-set.csv")

X_test = df.drop(columns=["id", "attack_cat", "label"])
y_test = df["label"]

# Load selected candidate
model = joblib.load(
    "models/xgboost_tuned_experiment_2.joblib"
)

# Predictions
predictions = model.predict(X_test)
probabilities = model.predict_proba(X_test)[:, 1]

# Evaluation
print("\n====== EXPERIMENT 2: OFFICIAL TEST RESULTS ======")

print("Accuracy:", accuracy_score(y_test, predictions))
print("Precision:", precision_score(y_test, predictions))
print("Recall:", recall_score(y_test, predictions))
print("F1 Score:", f1_score(y_test, predictions))
print("ROC-AUC:", roc_auc_score(y_test, probabilities))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

print("\nClassification Report:")
print(classification_report(y_test, predictions))

print("\nEvaluation completed!")
