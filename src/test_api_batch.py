
import pandas as pd
import json
import urllib.request

from sklearn.metrics import confusion_matrix, classification_report

df = pd.read_csv("data/UNSW_NB15_testing-set.csv")

# Select 20 normal and 20 attack records
normal = df[df["label"] == 0].sample(n=20, random_state=42)
attacks = df[df["label"] == 1].sample(n=20, random_state=42)

test_data = pd.concat([normal, attacks])

actual = []
predicted = []

for _, row in test_data.iterrows():

    features = row.drop(
        ["id", "attack_cat", "label"]
    ).to_dict()

    payload = {"features": features}

    data = json.dumps(
        payload,
        default=lambda x: x.item() if hasattr(x, "item") else str(x)
    ).encode("utf-8")

    req = urllib.request.Request(
        "http://127.0.0.1:5000/predict",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with urllib.request.urlopen(req) as response:
        result = json.loads(response.read().decode())

    actual.append(int(row["label"]))
    predicted.append(result["prediction"])

print("\n====== CYBERSHIELD BATCH API TEST ======")

print("Total records:", len(actual))

print("\nConfusion Matrix:")
print(confusion_matrix(actual, predicted))

print("\nClassification Report:")
print(classification_report(
    actual, predicted,
    target_names=["Normal", "Attack"],
    zero_division=0
))

print("Batch API testing completed!")
