
import pandas as pd

# Load training dataset
df = pd.read_csv("data/UNSW_NB15_training-set.csv")

print("\n========== DATASET INFORMATION ==========")

# Dataset dimensions
print("\nDataset Shape:")
print(df.shape)

# Column names
print("\nColumn Names:")
print(df.columns.tolist())

# Data types
print("\nData Types:")
print(df.dtypes)

# Normal and attack distribution
print("\nTraffic Distribution:")
print(df["label"].value_counts())

# Attack categories
print("\nAttack Categories:")
print(df["attack_cat"].value_counts())

# Missing values
print("\nMissing Values:")
print(df.isnull().sum().sum())

# Duplicate records
print("\nDuplicate Records:")
print(df.duplicated().sum())

# First five records
print("\nFirst Five Records:")
print(df.head())
