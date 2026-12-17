
import pandas as pd
import numpy as np
import joblib

from sklearn.model_selection import train_test_split

# Load training dataset
data = pd.read_csv("data/UNSW_NB15_training-set.csv")

X = data.drop(columns=["id", "attack_cat", "label"])
y = data["label"]

# Recreate original validation split
X_train, X_val, y_train, y_val = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# Load trained XGBoost pipeline
model = joblib.load("models/xgboost_pipeline.joblib")

# Predictions on validation data
predictions = model.predict(X_val)
probabilities = model.predict_proba(X_val)[:, 1]

# Create analysis dataframe
results = X_val.copy()

results["actual"] = y_val.to_numpy()
results["predicted"] = predictions
results["probability"] = probabilities
results["attack_cat"] = data.loc[X_val.index, "attack_cat"].to_numpy()

# Select Fuzzers records
fuzzers = results[
    results["attack_cat"] == "Fuzzers"
].copy()

# Correctly detected Fuzzers
fuzzers_tp = fuzzers[
    (fuzzers["actual"] == 1) &
    (fuzzers["predicted"] == 1)
]

# Missed Fuzzers
fuzzers_fn = fuzzers[
    (fuzzers["actual"] == 1) &
    (fuzzers["predicted"] == 0)
]

print("\n========== FUZZERS ANALYSIS ==========")

print("Total Fuzzers:", len(fuzzers))
print("Correctly detected:", len(fuzzers_tp))
print("Missed:", len(fuzzers_fn))

if len(fuzzers) > 0:
    print(
        "Fuzzers recall:",
        round(len(fuzzers_tp) / len(fuzzers), 4)
    )

# Compare numerical features
features = [
    "dur", "spkts", "dpkts",
    "sbytes", "dbytes", "rate",
    "sttl", "dttl", "sload", "dload",
    "smean", "dmean", "ct_srv_dst",
    "ct_state_ttl"
]

comparison = pd.DataFrame({
    "Detected_Fuzzers": fuzzers_tp[features].mean(),
    "Missed_Fuzzers": fuzzers_fn[features].mean()
})

comparison["Difference"] = (
    comparison["Missed_Fuzzers"] -
    comparison["Detected_Fuzzers"]
)

print("\n========== FUZZERS FEATURE COMPARISON ==========")
print(comparison.round(3).to_string())

# Compare categorical features
for feature in ["proto", "service", "state"]:
    print(f"\n========== {feature.upper()} ==========")

    for name, group in [
        ("Detected", fuzzers_tp),
        ("Missed", fuzzers_fn)
    ]:
        print(f"\n{name}:")
        print(
            group[feature]
            .value_counts(normalize=True)
            .head(10)
            .round(3)
        )

comparison.to_csv(
    "models/fuzzer_feature_comparison.csv"
)

print("\nSaved: models/fuzzer_feature_comparison.csv")
print("\nFuzzers analysis completed!")
