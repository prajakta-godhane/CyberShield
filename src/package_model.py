
import joblib
import os
from datetime import datetime

# Selected model
model_path = "models/xgboost_tuned_experiment_2.joblib"

# Load complete ML pipeline
model = joblib.load(model_path)

# Package model and configuration
model_package = {
    "model": model,
    "model_name": "CyberShield XGBoost",
    "model_version": "1.0",
    "threshold": 0.45,
    "target_classes": {
        0: "Normal",
        1: "Attack"
    },
    "dataset": "UNSW-NB15",
    "created_at": datetime.now().isoformat()
}

# Save package
output_path = "models/cybershield_model_v1.joblib"

joblib.dump(model_package, output_path)

# Verify saved package
loaded_package = joblib.load(output_path)

print("Model packaged successfully!")
print("Model:", loaded_package["model_name"])
print("Version:", loaded_package["model_version"])
print("Threshold:", loaded_package["threshold"])
print("Output:", output_path)
print("File exists:", os.path.exists(output_path))
