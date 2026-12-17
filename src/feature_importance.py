
import joblib
import pandas as pd
import matplotlib.pyplot as plt

# 1. Load trained XGBoost pipeline
model = joblib.load("models/xgboost_pipeline.joblib")

# 2. Get preprocessing and classifier
preprocessor = model.named_steps["preprocessor"]
xgb_model = model.named_steps["classifier"]

# 3. Get transformed feature names
feature_names = preprocessor.get_feature_names_out()

# 4. Get feature importance scores
importance_scores = xgb_model.feature_importances_

# 5. Create DataFrame
importance_df = pd.DataFrame({
    "Feature": feature_names,
    "Importance": importance_scores
})

# 6. Sort features by importance
importance_df = importance_df.sort_values(
    by="Importance",
    ascending=False
)

# 7. Display top 20 features
top_features = importance_df.head(20)

print("\nTOP 20 IMPORTANT FEATURES")
print(top_features.to_string(index=False))

# 8. Save complete feature importance
importance_df.to_csv(
    "models/xgboost_feature_importance.csv",
    index=False
)

# 9. Plot top 20 features
plt.figure(figsize=(12, 8))

plt.barh(
    top_features["Feature"],
    top_features["Importance"]
)

plt.xlabel("Importance Score")
plt.ylabel("Network Features")
plt.title("XGBoost - Top 20 Feature Importance")

plt.gca().invert_yaxis()

plt.tight_layout()

# 10. Save graph
plt.savefig(
    "models/xgboost_feature_importance.png",
    dpi=300,
    bbox_inches="tight"
)

plt.show()

print("\nFeature importance analysis completed!")
