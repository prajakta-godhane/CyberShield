
import pandas as pd

train = pd.read_csv("data/UNSW_NB15_training-set.csv")
test = pd.read_csv("data/UNSW_NB15_testing-set.csv")

print("\n========== TEST DATA ANALYSIS ==========")

print("\nTesting Traffic Distribution:")
print(test["label"].value_counts())

print("\nTesting Attack Categories:")
print(test["attack_cat"].value_counts())

print("\nCategorical Features:")
for col in ["proto", "service", "state"]:
    print(f"\n{col}:")
    print(test[col].value_counts().head(10))

print("\nMissing Values:")
print("Training:", train.isnull().sum().sum())
print("Testing:", test.isnull().sum().sum())

print("\nDuplicate Records:")
print("Training:", train.duplicated().sum())
print("Testing:", test.duplicated().sum())

print("\nColumn Comparison:")
print("Same columns:", list(train.columns) == list(test.columns))

print("\nNumeric Feature Summary:")
print(train.describe().round(2))
