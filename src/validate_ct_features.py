
import pandas as pd
from collections import Counter, deque
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_PATH = BASE_DIR / "data" / "UNSW-NB15_1.csv"
FEATURE_PATH = BASE_DIR / "data" / "NUSW-NB15_features.csv"

WINDOW_SIZE = 100

# Load original feature names
feature_info = pd.read_csv(FEATURE_PATH, encoding="cp1252")

columns = (
    feature_info["Name"]
    .dropna()
    .astype(str)
    .str.strip()
    .str.replace("ct_src_ ltm", "ct_src_ltm", regex=False)
    .tolist()
)

# Load original UNSW-NB15 records
df = pd.read_csv(
    DATA_PATH,
    header=None,
    names=columns,
    encoding="utf-8-sig",
    low_memory=False
)

# Preserve original order (already sorted by Ltime)
df = df.sort_values("Ltime", kind="stable").reset_index(drop=True)

feature_keys = {
    "ct_dst_ltm": ["dstip"],
    "ct_src_ltm": ["srcip"],
    "ct_src_dport_ltm": ["srcip", "dsport"],
    "ct_dst_sport_ltm": ["dstip", "sport"],
    "ct_dst_src_ltm": ["srcip", "dstip"]
}


def calculate_window_count(keys):
    result = []
    window = deque()
    counts = Counter()

    for key in keys:

        # Count matching keys in the previous 100 records
        result.append(counts[key])

        # Add current record after calculating its count
        window.append(key)
        counts[key] += 1

        # Keep only the latest 100 records
        if len(window) > WINDOW_SIZE:
            old_key = window.popleft()
            counts[old_key] -= 1

            if counts[old_key] == 0:
                del counts[old_key]

    return result


print("Records:", len(df))
print("Sorted by Ltime:", df["Ltime"].is_monotonic_increasing)
print("Window size:", WINDOW_SIZE)
print("Current record excluded from count.")

for feature, key_columns in feature_keys.items():

    keys = list(
        df[key_columns]
        .fillna("MISSING")
        .astype(str)
        .itertuples(index=False, name=None)
    )

    calculated = pd.Series(calculate_window_count(keys))
    actual = pd.to_numeric(df[feature], errors="coerce")

    valid = actual.notna()

    matches = (calculated[valid] == actual[valid]).sum()
    total = valid.sum()

    percentage = matches / total * 100 if total else 0

    print("\n" + "=" * 45)
    print("Feature:", feature)
    print(f"Exact matches: {matches}/{total}")
    print(f"Match percentage: {percentage:.2f}%")

print("\nValidation completed.")
