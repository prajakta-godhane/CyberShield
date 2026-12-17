
import pandas as pd
import numpy as np
import joblib

from sklearn.metrics import confusion_matrix

# Load official testing data
data = pd.read_csv("data/UNSW_NB15_testing-set.csv")

X = data.drop(columns=["id", "attack_cat", "label"])
y = data["label"].to_numpy()

# Load model
model = joblib.load("models/xgboost_pipeline.joblib")

# Predict
predictions = model.predict(X)
probabilities = model.predict_proba(X)[:, 1]

# Identify four groups
tp = (y == 1) & (predictions == 1)
tn = (y == 0) & (predictions == 0)
fp = (y == 0) & (predictions == 1)
fn = (y == 1) & (predictions == 0)

data["prediction"] = predictions
data["attack_probability"] = probabilities

data["result"] = np.select(
    [tp, tn, fp, fn],
    ["TP", "TN", "FP", "FN"],
    default="Unknown"
)

# 1. Compare group counts
print("\n========== PREDICTION GROUPS ==========")
print(data["result"].value_counts())

# 2. Analyse attack categories among missed attacks
print("\n========== MISSED ATTACK CATEGORIES ==========")

print(
    data.loc[fn, "attack_cat"]
    .value_counts()
    .to_string()
)

# 3. Compare protocols in all four groups
print("\n========== PROTOCOL DISTRIBUTION ==========")

for group in ["TP", "TN", "FP", "FN"]:
    print(f"\n{group}:")
    print(
        data.loc[data["result"] == group, "proto"]
        .value_counts(normalize=True)
        .head(10)
        .round(3)
    )

# 4. Compare service and state patterns
for feature in ["service", "state"]:
    print(f"\n========== {feature.upper()} DISTRIBUTION ==========")

    for group in ["TP", "TN", "FP", "FN"]:
        print(f"\n{group}:")
        print(
            data.loc[data["result"] == group, feature]
            .value_counts(normalize=True)
            .head(10)
            .round(3)
        )

# 5. Compare numerical feature averages
numeric_features = [
    "dur", "spkts", "dpkts", "sbytes", "dbytes",
    "rate", "sttl", "dttl", "sload", "dload",
    "smean", "dmean", "ct_srv_dst", "ct_state_ttl"
]

print("\n========== NUMERICAL FEATURE COMPARISON ==========")

comparison = data.groupby("result")[numeric_features].mean().T

print(comparison.round(3).to_string())

# 6. Save comparison
comparison.to_csv("models/error_feature_comparison.csv")

print("\nSaved: models/error_feature_comparison.csv")
print("\nDeep error analysis completed!")
