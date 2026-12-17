import pandas as pd
import joblib
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

CSV_PATH = BASE_DIR / "data" / "live_flows_v7_14.csv"
MODEL_PATH = BASE_DIR / "models" / "cybershield_model_v1.joblib"

live_df = pd.read_csv(CSV_PATH)
package = joblib.load(MODEL_PATH)
model = package["model"]

expected_features = list(model.feature_names_in_)

candidate_mapping = {
    "dur": "duration",
    "proto": "protocol",
    "spkts": "fwd_packets",
    "dpkts": "bwd_packets",
    "sbytes": "fwd_bytes",
    "dbytes": "bwd_bytes",
    "rate": "packets_per_second",
    "sttl": "fwd_ipv4_ttl_values",
    "dttl": "bwd_ipv4_ttl_values",
    "sload": "(fwd_bytes * 8) / duration",
    "dload": "(bwd_bytes * 8) / duration",
    "sinpkt": "fwd_iat_mean * 1000 (ms)",
    "dinpkt": "bwd_iat_mean * 1000 (ms)",
    "smean": "fwd_bytes / fwd_packets",
    "dmean": "bwd_bytes / bwd_packets",
    "synack": "synack_delay",
    "ackdat": "ack_delay",
}

conditional = {
    "spkts", "dpkts", "sbytes", "dbytes",
    "sttl", "dttl", "synack", "ackdat"
}

derived = {"sload", "dload", "smean", "dmean"}

rows = []

for feature in expected_features:
    candidate = candidate_mapping.get(feature)

    if candidate is None:
        status = "REQUIRES COLLECTION OR DERIVATION"
        candidate = "Not mapped"

    elif feature in derived:
        status = "DERIVED - VERIFY DEFINITION"

    elif feature in conditional:
        status = "CONDITIONAL - VERIFY DEFINITION"

    else:
        status = "CANDIDATE - VERIFY DEFINITION"

    rows.append({
        "model_feature": feature,
        "live_candidate": candidate,
        "status": status
    })

report = pd.DataFrame(rows)

print("\n====== CYBERSHIELD V7.14 MAPPING AUDIT ======")
print(report.to_string(index=False))

print("\n====== SUMMARY ======")
print("Total model features:", len(report))
print("Mapped candidates:", report["status"].str.contains(
    "CANDIDATE|CONDITIONAL|DERIVED"
).sum())
print("Features requiring work:", report["status"].str.contains(
    "REQUIRES"
).sum())

output = BASE_DIR / "data" / "feature_mapping_audit.csv"
report.to_csv(output, index=False)

print("\nCollector columns:", len(live_df.columns))
print("Flow records:", len(live_df))
print("Report saved to:", output)
