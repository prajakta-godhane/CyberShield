
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder
from sklearn.pipeline import Pipeline

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

from xgboost import XGBClassifier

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

# 6. Create XGBoost model
xgb = XGBClassifier(
    n_estimators=300,
    max_depth=6,
    learning_rate=0.1,
    subsample=0.8,
    colsample_bytree=0.8,
    objective="binary:logistic",
    eval_metric="logloss",
    tree_method="hist",
    random_state=42,
    n_jobs=-1
)

# 7. Create pipeline
model = Pipeline(steps=[
    ("preprocessor", preprocessor),
    ("classifier", xgb)
])

# 8. Train model
print("\nTraining XGBoost model...")

model.fit(X_train, y_train)

print("Training completed!")

# 9. Make predictions
y_pred = model.predict(X_val)

# 10. Evaluate model
print("\nXGBOOST RESULTS")

print("Accuracy:", accuracy_score(y_val, y_pred))

print("Precision:", precision_score(
    y_val, y_pred, zero_division=0
))

print("Recall:", recall_score(
    y_val, y_pred, zero_division=0
))

print("F1 Score:", f1_score(
    y_val, y_pred, zero_division=0
))

print("\nConfusion Matrix:")
print(confusion_matrix(y_val, y_pred))

print("\nClassification Report:")
print(classification_report(
    y_val, y_pred, zero_division=0
))

# 11. Save model
joblib.dump(
    model,
    "models/xgboost_pipeline.joblib"
)

print("\nXGBoost model saved successfully!")
