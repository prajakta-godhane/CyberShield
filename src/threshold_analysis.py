
import pandas as pd
import numpy as np
import joblib
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

# 1. Load training dataset
data = pd.read_csv("data/UNSW_NB15_training-set.csv")

X = data.drop(columns=["id", "attack_cat", "label"])
y = data["label"]

# 2. Recreate the original validation split
X_train, X_val, y_train, y_val = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# 3. Load saved XGBoost pipeline
model = joblib.load("models/xgboost_pipeline.joblib")

# 4. Get attack probabilities
y_probability = model.predict_proba(X_val)[:, 1]

# 5. Test different thresholds
thresholds = [0.30, 0.40, 0.50, 0.60, 0.70]

results = []

for threshold in thresholds:

    y_pred = (y_probability >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_val, y_pred, labels=[0, 1]
    ).ravel()

    accuracy = accuracy_score(y_val, y_pred)
    precision = precision_score(
        y_val, y_pred, zero_division=0
    )
    recall = recall_score(
        y_val, y_pred, zero_division=0
    )
    f1 = f1_score(
        y_val, y_pred, zero_division=0
    )

    results.append({
        "Threshold": threshold,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1 Score": f1,
        "False Positives": fp,
        "False Negatives": fn,
        "True Positives": tp,
        "True Negatives": tn
    })

# 6. Display comparison
results_df = pd.DataFrame(results)

print("\n========== THRESHOLD ANALYSIS ==========\n")
print(results_df.round(4).to_string(index=False))

# 7. Plot metric comparison
plt.figure(figsize=(10, 6))

for metric in ["Precision", "Recall", "F1 Score"]:
    plt.plot(
        results_df["Threshold"],
        results_df[metric],
        marker="o",
        label=metric
    )

plt.xlabel("Classification Threshold")
plt.ylabel("Score")
plt.title("CyberShield - Threshold Performance Analysis")
plt.xticks(thresholds)
plt.ylim(0, 1.05)
plt.grid(alpha=0.3)
plt.legend()
plt.tight_layout()

plt.savefig(
    "models/threshold_comparison.png",
    dpi=300
)

plt.show()

print("\nPlot saved: models/threshold_comparison.png")
