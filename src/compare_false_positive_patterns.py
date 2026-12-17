
import pandas as pd
import numpy as np
import joblib

from sklearn.model_selection import train_test_split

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

# Load models
baseline = joblib.load("models/xgboost_pipeline.joblib")
experiment_2 = joblib.load(
    "models/xgboost_tuned_experiment_2.joblib"
)

# Predictions
baseline_pred = baseline.predict(X_val)
experiment_pred = experiment_2.predict(X_val)

# Identify false positives
actual_normal = (y_val.to_numpy() == 0)

fp_baseline = actual_normal & (baseline_pred == 1)
fp_experiment = actual_normal & (experiment_pred == 1)

groups = {
    "Common": fp_baseline & fp_experiment,
    "Baseline_only": fp_baseline & ~fp_experiment,
    "Experiment2_only": ~fp_baseline & fp_experiment
}

# Analyse network characteristics
categorical_cols = ["proto", "service", "state"]

numerical_cols = [
    "dur", "spkts", "dpkts", "sbytes",
    "dbytes", "rate", "sttl", "dttl",
    "sload", "dload", "ct_srv_dst",
    "ct_state_ttl"
]

for name, mask in groups.items():

    group = X_val.loc[mask]

    print(f"\n========== {name} ==========")
    print("Records:", len(group))

    print("\nCategorical distributions:")

    for col in categorical_cols:
        print(f"\n{col}:")
        print(
            group[col]
            .value_counts(normalize=True)
            .head(5)
            .round(3)
        )

    print("\nNumerical feature averages:")
    print(group[numerical_cols].mean().round(2))

    group.to_csv(
        f"models/{name.lower()}_false_positives.csv",
        index=False
    )

print("\nPattern analysis completed!")
