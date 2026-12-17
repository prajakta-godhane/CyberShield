
import pandas as pd
import joblib
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

CSV_PATH = BASE_DIR / "data" / "live_flows_v7_1.csv"
MODEL_PATH = BASE_DIR / "models" / "cybershield_model_v1.joblib"

# Load live network data
live_df = pd.read_csv(CSV_PATH)

# Load trained model package
package = joblib.load(MODEL_PATH)

model = package["model"]

# Get the 42 expected model features
expected_features = list(model.feature_names_in_)

live_features = list(live_df.columns)

print("\n====== CYBERSHIELD V8 FEATURE AUDIT ======")

print("\nExpected model features:", len(expected_features))
print("Live collector columns:", len(live_features))

# Identify exact column-name matches
exact_matches = [
    feature for feature in expected_features
    if feature in live_features
]

missing_features = [
    feature for feature in expected_features
    if feature not in live_features
]

print("\nExact column-name matches:")
for feature in exact_matches:
    print("  ", feature)

print("\nFeatures not collected under the expected name:")
for feature in missing_features:
    print("  ", feature)

print("\n====== COMPATIBILITY SUMMARY ======")

print("Exact name matches:", len(exact_matches))
print("Missing expected names:", len(missing_features))

print("\nIMPORTANT:")
print("Matching column names do not guarantee matching definitions.")
print("Do not send live data to the model yet.")
