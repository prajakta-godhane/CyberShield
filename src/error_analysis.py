
import pandas as pd
import numpy as np
import joblib

from sklearn.metrics import confusion_matrix

# 1. Load official testing dataset
data = pd.read_csv("data/UNSW_NB15_testing-set.csv")

X_test = data.drop(
    columns=["id", "attack_cat", "label"]
)

y_test = data["label"].to_numpy()

# 2. Load trained model
model = joblib.load("models/xgboost_pipeline.joblib")

# 3. Generate predictions and probabilities
y_pred = model.predict(X_test)
y_probability = model.predict_proba(X_test)[:, 1]

# 4. Identify prediction errors
fp_indices = np.where(
    (y_test == 0) & (y_pred == 1)
)[0]

fn_indices = np.where(
    (y_test == 1) & (y_pred == 0)
)[0]

# 5. Create error records
false_positives = data.iloc[fp_indices].copy()
false_negatives = data.iloc[fn_indices].copy()

false_positives["predicted_label"] = 1
false_positives["attack_probability"] = y_probability[fp_indices]

false_negatives["predicted_label"] = 0
false_negatives["attack_probability"] = y_probability[fn_indices]

# 6. Display error counts
print("\n========== ERROR ANALYSIS ==========")

print("False Positives:", len(false_positives))
print("False Negatives:", len(false_negatives))

# 7. Analyse missed attack categories
print("\n========== FALSE NEGATIVE ATTACK CATEGORIES ==========")

print(
    false_negatives["attack_cat"]
    .value_counts()
    .to_string()
)

# 8. Probability analysis
print("\n========== FALSE POSITIVE PROBABILITY ==========")
print(false_positives["attack_probability"].describe())

print("\n========== FALSE NEGATIVE PROBABILITY ==========")
print(false_negatives["attack_probability"].describe())

# 9. Save complete error records
false_positives.to_csv(
    "models/false_positives.csv",
    index=False
)

false_negatives.to_csv(
    "models/false_negatives.csv",
    index=False
)

# 10. Display sample records
print("\n========== FALSE POSITIVE SAMPLES ==========")
print(
    false_positives[
        ["proto", "service", "state", "attack_probability"]
    ].head(10).to_string(index=False)
)

print("\n========== FALSE NEGATIVE SAMPLES ==========")
print(
    false_negatives[
        ["proto", "service", "state", "attack_cat",
         "attack_probability"]
    ].head(10).to_string(index=False)
)

print("\nError analysis completed successfully!")
