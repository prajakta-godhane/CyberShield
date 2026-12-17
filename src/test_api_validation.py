
import pandas as pd
import json
import urllib.request
import urllib.error

# Load one real record
df = pd.read_csv("data/UNSW_NB15_testing-set.csv")
row = df.iloc[0]

features = row.drop(
    ["id", "attack_cat", "label"]
).to_dict()

# Intentionally insert invalid numerical data
features["dur"] = "invalid_text"

payload = {"features": features}

data = json.dumps(payload).encode("utf-8")

req = urllib.request.Request(
    "http://127.0.0.1:5000/predict",
    data=data,
    headers={"Content-Type": "application/json"},
    method="POST"
)

try:
    with urllib.request.urlopen(req) as response:
        print(response.status)
        print(response.read().decode())

except urllib.error.HTTPError as error:
    print("HTTP Status:", error.code)
    print("API Response:", error.read().decode())
