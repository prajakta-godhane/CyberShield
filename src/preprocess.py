
import pandas as pd
import joblib

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder


# 1. Load datasets
train = pd.read_csv("data/UNSW_NB15_training-set.csv")
test = pd.read_csv("data/UNSW_NB15_testing-set.csv")


# 2. Separate input features (X) and target (y)
# Remove ID and attack category to prevent leakage

X_train = train.drop(columns=["id", "attack_cat", "label"])
y_train = train["label"]

X_test = test.drop(columns=["id", "attack_cat", "label"])
y_test = test["label"]


# 3. Identify categorical and numerical columns

categorical_features = ["proto", "service", "state"]

numerical_features = [
    col for col in X_train.columns
    if col not in categorical_features
]

print("Categorical features:", categorical_features)
print("Number of numerical features:", len(numerical_features))


# 4. Create preprocessing pipeline

preprocessor = ColumnTransformer(
    transformers=[
        (
            "categorical",
            OneHotEncoder(handle_unknown="ignore"),
            categorical_features
        ),
        (
            "numerical",
            "passthrough",
            numerical_features
        )
    ]
)


# 5. Fit only on training data
X_train_processed = preprocessor.fit_transform(X_train)

# Transform testing data using the same fitted pipeline
X_test_processed = preprocessor.transform(X_test)


# 6. Display results

print("\n========== PREPROCESSING RESULTS ==========")

print("Original training shape:", X_train.shape)
print("Original testing shape:", X_test.shape)

print("Processed training shape:", X_train_processed.shape)
print("Processed testing shape:", X_test_processed.shape)

print("\nTraining target distribution:")
print(y_train.value_counts())

print("\nTesting target distribution:")
print(y_test.value_counts())


# 7. Save the fitted preprocessor

joblib.dump(preprocessor, "models/preprocessor.joblib")

print("\nPreprocessor saved successfully!")
