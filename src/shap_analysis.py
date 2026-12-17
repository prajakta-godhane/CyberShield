
import pandas as pd
import numpy as np
import joblib
import shap
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split

# 1. Load dataset
data = pd.read_csv("data/UNSW_NB15_training-set.csv")

# 2. Separate features and target
X = data.drop(columns=["id", "attack_cat", "label"])
y = data["label"]

# 3. Recreate the same validation split
X_train, X_val, y_train, y_val = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# 4. Load trained XGBoost pipeline
model = joblib.load("models/xgboost_pipeline.joblib")

# 5. Extract preprocessing and XGBoost classifier
preprocessor = model.named_steps["preprocessor"]
xgb_model = model.named_steps["classifier"]

# 6. Transform validation data
X_processed = preprocessor.transform(X_val)

# Convert sparse matrix to dense if required
if hasattr(X_processed, "toarray"):
    X_processed = X_processed.toarray()

# 7. Select 300 records for SHAP analysis
rng = np.random.default_rng(42)

sample_indices = rng.choice(
    X_processed.shape[0],
    size=300,
    replace=False
)

X_sample = X_processed[sample_indices]

# 8. Get transformed feature names
feature_names = preprocessor.get_feature_names_out()

# 9. Create SHAP explainer
explainer = shap.TreeExplainer(xgb_model)

shap_values = explainer.shap_values(X_sample)

# Handle different SHAP output formats
if isinstance(shap_values, list):
    shap_values = shap_values[1]

if shap_values.ndim == 3:
    shap_values = shap_values[:, :, 1]

# 10. SHAP Summary Plot
print("\nGenerating SHAP Summary Plot...")

shap.summary_plot(
    shap_values,
    X_sample,
    feature_names=feature_names,
    max_display=20,
    show=False
)

plt.tight_layout()

plt.savefig(
    "models/shap_summary.png",
    dpi=300,
    bbox_inches="tight"
)

plt.show()

# 11. SHAP Feature Importance Bar Plot
print("\nGenerating SHAP Feature Importance Plot...")

shap.summary_plot(
    shap_values,
    X_sample,
    feature_names=feature_names,
    plot_type="bar",
    max_display=20,
    show=False
)

plt.tight_layout()

plt.savefig(
    "models/shap_feature_importance.png",
    dpi=300,
    bbox_inches="tight"
)

plt.show()

print("\nSHAP analysis completed successfully!")
