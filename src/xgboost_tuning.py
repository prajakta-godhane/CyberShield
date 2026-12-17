
import pandas as pd
import numpy as np

from sklearn.model_selection import train_test_split
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

from xgboost import XGBClassifier

# 1. Load training dataset
data = pd.read_csv("data/UNSW_NB15_training-set.csv")

X = data.drop(columns=["id", "attack_cat", "label"])
y = data["label"]
attack_categories = data["attack_cat"]

# 2. Split data
X_train, X_val, y_train, y_val = train_test_split(
    X, y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# Keep validation attack categories aligned
categories_val = attack_categories.loc[X_val.index]

# 3. Preprocessing
categorical_features = ["proto", "service", "state"]

numerical_features = [
    col for col in X.columns
    if col not in categorical_features
]

preprocessor = ColumnTransformer(
    transformers=[
        ("categorical",
         OneHotEncoder(handle_unknown="ignore"),
         categorical_features),
        ("numerical", "passthrough", numerical_features)
    ]
)

# 4. Experiment configurations
experiments = [
    {
        "name": "Baseline",
        "n_estimators": 300,
        "max_depth": 6,
        "learning_rate": 0.1
    },
    {
        "name": "Experiment 1",
        "n_estimators": 400,
        "max_depth": 4,
        "learning_rate": 0.05
    },
    {
        "name": "Experiment 2",
        "n_estimators": 400,
        "max_depth": 8,
        "learning_rate": 0.05
    }
]

results = []

# 5. Train and evaluate
for config in experiments:

    print("\nTraining:", config["name"])

    model = Pipeline(steps=[
        ("preprocessor", preprocessor),
        ("classifier", XGBClassifier(
            n_estimators=config["n_estimators"],
            max_depth=config["max_depth"],
            learning_rate=config["learning_rate"],
            subsample=0.8,
            colsample_bytree=0.8,
            objective="binary:logistic",
            eval_metric="logloss",
            tree_method="hist",
            random_state=42,
            n_jobs=-1
        ))
    ])

    model.fit(X_train, y_train)

    predictions = model.predict(X_val)

    accuracy = accuracy_score(y_val, predictions)
    precision = precision_score(y_val, predictions)
    recall = recall_score(y_val, predictions)
    f1 = f1_score(y_val, predictions)

    tn, fp, fn, tp = confusion_matrix(
        y_val, predictions
    ).ravel()

    fuzzer_mask = (
        (y_val.to_numpy() == 1) &
        (categories_val.to_numpy() == "Fuzzers")
    )

    fuzzer_recall = np.mean(
        predictions[fuzzer_mask] == 1
    )

    results.append({
        "Model": config["name"],
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1": f1,
        "Fuzzers Recall": fuzzer_recall,
        "FP": fp,
        "FN": fn
    })

    if config["name"] != "Baseline":
        model_name = (
            "models/xgboost_tuned_"
            + config["name"].lower().replace(" ", "_")
            + ".joblib"
        )

        import joblib
        joblib.dump(model, model_name)

# 6. Compare experiments
results_df = pd.DataFrame(results)

print("\n========== XGBOOST EXPERIMENT COMPARISON ==========")
print(results_df.round(4).to_string(index=False))

results_df.to_csv(
    "models/xgboost_tuning_results.csv",
    index=False
)

print("\nTuning experiment completed!")
