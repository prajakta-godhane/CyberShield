
import pandas as pd
import json
import urllib.request
import urllib.error
import os
from pathlib import Path
from dotenv import load_dotenv

# Load environment variables
BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

API_KEY = os.getenv("CYBERSHIELD_API_KEY")

if not API_KEY:
    raise RuntimeError("CYBERSHIELD_API_KEY not found in .env")

# Registered MacBook agent ID
AGENT_ID = "271588e1-5930-441c-8c93-69259fec1995"

# Load one real attack record
df = pd.read_csv(BASE_DIR / "data" / "UNSW_NB15_testing-set.csv")
row = df[df["label"] == 1].iloc[0]

features = row.drop(
    ["id", "attack_cat", "label"]
).to_dict()

actual_label = int(row["label"])

# Prepare API request
payload = {
    "agent_id": AGENT_ID,
    "features": features
}

data = json.dumps(payload).encode("utf-8")

req = urllib.request.Request(
    "http://127.0.0.1:5000/predict",
    data=data,
    headers={
        "Content-Type": "application/json",
        "X-API-Key": API_KEY
    },
    method="POST"
)

print("\n====== CYBERSHIELD API TEST ======")
print("Actual class:", "Attack" if actual_label == 1 else "Normal")

try:
    with urllib.request.urlopen(req) as response:
        result = json.loads(response.read().decode())

        print("HTTP Status:", response.status)
        print("API Response:")
        print(json.dumps(result, indent=4))

except urllib.error.HTTPError as error:
    print("HTTP Error:", error.code)
    print(error.read().decode())

except Exception as error:
    print("Request failed:", error)
