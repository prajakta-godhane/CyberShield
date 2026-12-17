
import pandas as pd
import numpy as np
import joblib
import shap
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split

# 1. Load dataset
data = pd.read_csv("data/UNSW_NB15_training-set.csv")

X = data.drop(columns=["id", "attack_cat", "label"])
y = data["label"]

# 2. Recreate validation split
X_train, X_val, y_train, y_val = train_test_split(
    X, y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# 3. Load trained pipeline
model = joblib.load("models/xgboost_pipeline.joblib")

preprocessor = model.named_steps["preprocessor"]
xgb_model = model.named_steps["classifier"]

# 4. Get pipeline predictions
y_pred = model.predict(X_val)
y_true = y_val.to_numpy()

# 5. Select TP, TN and FN
tp_indices = np.where((y_true == 1) & (y_pred == 1))[0]
tn_indices = np.where((y_true == 0) & (y_pred == 0))[0]
fn_indices = np.where((y_true == 1) & (y_pred == 0))[0]

selected_records = {
    "True Positive": tp_indices[0],
    "True Negative": tn_indices[0],
    "False Negative": fn_indices[0]
}

# 6. Create SHAP explainer
explainer = shap.TreeExplainer(xgb_model)

feature_names = preprocessor.get_feature_names_out()

# 7. Explain each selected record
for record_type, index in selected_records.items():

    print("\n" + "=" * 45)
    print("EXPLANATION:", record_type)
    print("=" * 45)

    record = X_val.iloc[[index]]

    # IMPORTANT: Preserve sparse representation
    transformed_sparse = preprocessor.transform(record)

    # Dense copy only for displaying feature values
    if hasattr(transformed_sparse, "toarray"):
        transformed_dense = transformed_sparse.toarray()
    else:
        transformed_dense = np.asarray(transformed_sparse)

    # 8. Pipeline prediction
    prediction = model.predict(record)[0]
    probability = model.predict_proba(record)[0][1]

    # 9. Direct prediction using SAME sparse input
    direct_prediction = xgb_model.predict(
        transformed_sparse
    )[0]

    direct_probability = xgb_model.predict_proba(
        transformed_sparse
    )[0][1]

    raw_margin = xgb_model.predict(
        transformed_sparse,
        output_margin=True
    )[0]

    print("\nPREDICTION VERIFICATION")
    print("Actual label:", y_true[index])
    print("Pipeline prediction:", prediction)
    print("Pipeline attack probability:", probability)
    print("Direct prediction:", direct_prediction)
    print("Direct attack probability:", direct_probability)
    print("Raw XGBoost margin:", raw_margin)

    # 10. Calculate SHAP using sparse input
    shap_values = explainer.shap_values(
        transformed_sparse
    )

    if isinstance(shap_values, list):
        shap_values = shap_values[1]

    if shap_values.ndim == 3:
        shap_values = shap_values[:, :, 1]

    base_value = explainer.expected_value

    if isinstance(base_value, (list, np.ndarray)):
        base_value = np.asarray(base_value).flatten()[-1]

    base_value = float(base_value)

    shap_output = np.sum(shap_values[0]) + base_value

    print("SHAP output:", shap_output)
    print(
        "Margin and SHAP difference:",
        abs(float(raw_margin) - float(shap_output))
    )

    print(
        "Pipeline and direct probability difference:",
        abs(float(probability) - float(direct_probability))
    )

    # 11. Create explanation
    explanation = shap.Explanation(
        values=shap_values[0],
        base_values=base_value,
        data=transformed_dense[0],
        feature_names=feature_names
    )

    # 12. Generate waterfall plot
    plt.figure(figsize=(12, 8))

    shap.plots.waterfall(
        explanation,
        max_display=15,
        show=False
    )

    plt.title(f"CyberShield - {record_type}")
    plt.tight_layout()

    filename = (
        "models/shap_"
        + record_type.lower().replace(" ", "_")
        + ".png"
    )

    plt.savefig(
        filename,
        dpi=300,
        bbox_inches="tight"
    )

    plt.show()
    plt.close()

    print("Saved:", filename)

print("\nAll SHAP explanations generated!")
