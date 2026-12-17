
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder
from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)


# 1. Load training dataset
df = pd.read_csv("data/UNSW_NB15_training-set.csv")


# 2. Separate features and target
X = df.drop(columns=["id", "attack_cat", "label"])
y = df["label"]


# 3. Identify categorical and numerical columns
categorical_features = ["proto", "service", "state"]

numerical_features = [
    col for col in X.columns
    if col not in categorical_features
]


# 4. Split training and validation data
X_train, X_val, y_train, y_val = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)


# 5. Create preprocessing pipeline
preprocessor = ColumnTransformer(
    transformers=[
        (
            "categorical",
            OneHotEncoder(handle_unknown="ignore"),
            categorical_features
        ),
        (
            "numerical",
            "passthrough",
            numerical_features
        )
    ]
)


# 6. Create Random Forest model
rf_model = RandomForestClassifier(
    n_estimators=200,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1
)


# 7. Combine preprocessing and model
model_pipeline = Pipeline([
    ("preprocessing", preprocessor),
    ("classifier", rf_model)
])


# 8. Train the model
print("Training Random Forest model...")

model_pipeline.fit(X_train, y_train)


# 9. Make validation predictions
y_pred = model_pipeline.predict(X_val)


# 10. Evaluate model
print("\n========== MODEL EVALUATION ==========")

print("Accuracy:", accuracy_score(y_val, y_pred))
print("Precision:", precision_score(y_val, y_pred))
print("Recall:", recall_score(y_val, y_pred))
print("F1 Score:", f1_score(y_val, y_pred))

print("\nConfusion Matrix:")
print(confusion_matrix(y_val, y_pred))

print("\nClassification Report:")
print(classification_report(y_val, y_pred))


# 11. Save trained model
joblib.dump(model_pipeline, "models/random_forest_pipeline.joblib")

print("\nRandom Forest model saved successfully!")
