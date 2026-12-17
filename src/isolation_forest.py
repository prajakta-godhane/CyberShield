
import pandas as pd
import numpy as np
import joblib

from sklearn.model_selection import train_test_split
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

# 1. Load dataset
data = pd.read_csv("data/UNSW_NB15_training-set.csv")

# 2. Separate features and target
X = data.drop(columns=["id", "attack_cat", "label"])
y = data["label"]

# 3. Split dataset
X_train, X_val, y_train, y_val = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# 4. Select categorical and numerical features
categorical_features = ["proto", "service", "state"]

numerical_features = [
    col for col in X_train.columns
    if col not in categorical_features
]

# 5. Preprocessing
preprocessor = ColumnTransformer(
    transformers=[
        (
            "categorical",
            OneHotEncoder(handle_unknown="ignore"),
            categorical_features
        ),
        ("numerical", "passthrough", numerical_features)
    ]
)

# 6. Create Isolation Forest pipeline
model = Pipeline(steps=[
    ("preprocessor", preprocessor),

    ("classifier", IsolationForest(
        n_estimators=200,
        contamination="auto",
        random_state=42,
        n_jobs=-1
    ))
])

# 7. Train ONLY on normal traffic
normal_mask = y_train == 0

X_train_normal = X_train.loc[normal_mask]

model.fit(X_train_normal)

print("\nModel trained successfully!")

# 8. Get validation anomaly scores
X_val_processed = model.named_steps["preprocessor"].transform(X_val)

isolation_model = model.named_steps["classifier"]

scores = isolation_model.decision_function(X_val_processed)

# 9. Analyse anomaly scores
print("\nANOMALY SCORE ANALYSIS")

print("Minimum score:", scores.min())
print("Maximum score:", scores.max())
print("Average score:", scores.mean())

print("\nScore Percentiles:")

for p in [1, 5, 10, 25, 50, 75, 90, 95, 99]:
    print(f"{p}th percentile:", np.percentile(scores, p))

# 10. Calculate scores on normal training records
X_normal_processed = model.named_steps["preprocessor"].transform(
    X_train_normal
)

normal_scores = isolation_model.decision_function(
    X_normal_processed
)

# 11. Compare different thresholds
print("\nTHRESHOLD COMPARISON")

threshold_results = []

for percentile in [1, 5, 10]:

    threshold = np.percentile(normal_scores, percentile)

    predictions = (scores < threshold).astype(int)

    accuracy = accuracy_score(y_val, predictions)

    precision = precision_score(
        y_val, predictions, zero_division=0
    )

    recall = recall_score(
        y_val, predictions, zero_division=0
    )

    f1 = f1_score(
        y_val, predictions, zero_division=0
    )

    cm = confusion_matrix(y_val, predictions)

    threshold_results.append({
        "Percentile": percentile,
        "Threshold": threshold,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1 Score": f1
    })

    print(f"\nThreshold: {percentile}%")
    print("Threshold value:", threshold)
    print("Accuracy:", accuracy)
    print("Precision:", precision)
    print("Recall:", recall)
    print("F1 Score:", f1)
    print("Confusion Matrix:")
    print(cm)

# 12. Default threshold comparison
print("\nDEFAULT THRESHOLD RESULTS")

default_predictions = (scores < 0).astype(int)

print("Accuracy:", accuracy_score(y_val, default_predictions))
print("Precision:", precision_score(
    y_val, default_predictions, zero_division=0
))
print("Recall:", recall_score(
    y_val, default_predictions, zero_division=0
))
print("F1 Score:", f1_score(
    y_val, default_predictions, zero_division=0
))

print("Confusion Matrix:")
print(confusion_matrix(y_val, default_predictions))

print("\nClassification Report:")
print(classification_report(
    y_val, default_predictions, zero_division=0
))

# 13. Save model
joblib.dump(
    model,
    "models/isolation_forest_pipeline.joblib"
)

print("\nIsolation Forest model saved successfully!")
