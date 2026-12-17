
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

# 3. Split into training and validation
X_train, X_val, y_train, y_val = train_test_split(
    X, y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# 4. Keep only normal training records
X_normal = X_train[y_train == 0]

# 5. Split normal records for training and calibration
X_fit, X_calibration = train_test_split(
    X_normal,
    test_size=0.20,
    random_state=42
)

# 6. Select features
categorical_features = ["proto", "service", "state"]

numerical_features = [
    col for col in X.columns
    if col not in categorical_features
]

# 7. Create preprocessing and model pipeline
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

model = Pipeline(steps=[
    ("preprocessor", preprocessor),
    ("classifier", IsolationForest(
        n_estimators=200,
        contamination="auto",
        random_state=42,
        n_jobs=-1
    ))
])

# 8. Train only on normal training subset
model.fit(X_fit)

# 9. Get calibration anomaly scores
calibration_scores = model.decision_function(X_calibration)

# 10. Get validation anomaly scores
validation_scores = model.decision_function(X_val)

# 11. Calculate thresholds using calibration data
print("\nCALIBRATED THRESHOLD EXPERIMENT")

results = []

for percentile in [1, 5, 10]:

    threshold = np.percentile(
        calibration_scores,
        percentile
    )

    predictions = (
        validation_scores < threshold
    ).astype(int)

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

    results.append({
        "Threshold": percentile,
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

# 12. Show comparison
results_df = pd.DataFrame(results)

print("\nFINAL THRESHOLD COMPARISON")
print(results_df.to_string(index=False))

# 13. Save trained model
joblib.dump(
    model,
    "models/isolation_forest_v2_pipeline.joblib"
)

print("\nImproved Isolation Forest saved successfully!")
