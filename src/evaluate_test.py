
import pandas as pd
import joblib
import matplotlib.pyplot as plt

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
    roc_auc_score,
    ConfusionMatrixDisplay,
    RocCurveDisplay
)

# 1. Load official testing dataset
test = pd.read_csv("data/UNSW_NB15_testing-set.csv")

X_test = test.drop(columns=["id", "attack_cat", "label"])
y_test = test["label"]

# 2. Load saved XGBoost pipeline
model = joblib.load("models/xgboost_pipeline.joblib")

# 3. Generate predictions
y_pred = model.predict(X_test)
y_probability = model.predict_proba(X_test)[:, 1]

# 4. Calculate evaluation metrics
print("\n========== OFFICIAL TEST RESULTS ==========")

print("Accuracy:", accuracy_score(y_test, y_pred))
print("Precision:", precision_score(y_test, y_pred))
print("Recall:", recall_score(y_test, y_pred))
print("F1 Score:", f1_score(y_test, y_pred))
print("ROC-AUC:", roc_auc_score(y_test, y_probability))

print("\nClassification Report:")
print(classification_report(y_test, y_pred))

# 5. Confusion Matrix
cm = confusion_matrix(y_test, y_pred)

print("\nConfusion Matrix:")
print(cm)

ConfusionMatrixDisplay(
    confusion_matrix=cm,
    display_labels=["Normal", "Attack"]
).plot(cmap="Blues")

plt.title("CyberShield - Official Test Confusion Matrix")
plt.tight_layout()
plt.savefig("models/test_confusion_matrix.png", dpi=300)
plt.show()

# 6. ROC Curve
RocCurveDisplay.from_predictions(y_test, y_probability)

plt.title("CyberShield - Official Test ROC Curve")
plt.tight_layout()
plt.savefig("models/test_roc_curve.png", dpi=300)
plt.show()

print("\nEvaluation completed successfully!")
