"""Train the earlier 29-feature experiment; it does not replace the 42-field live model."""

from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import recall_score
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier


BASE_DIR = Path(__file__).resolve().parent.parent
SOURCE_MODEL = BASE_DIR / "models" / "cybershield_model_v1.joblib"
TRAINING_DATA = BASE_DIR / "data" / "UNSW_NB15_training-set.csv"
OUTPUT_MODEL = BASE_DIR / "models" / "cybershield_live_model_29_experiment.joblib"

UNOBSERVABLE_FEATURES = {
    "ct_srv_src",
    "ct_state_ttl",
    "ct_dst_ltm",
    "ct_src_dport_ltm",
    "ct_dst_sport_ltm",
    "ct_dst_src_ltm",
    "ct_src_ltm",
    "ct_srv_dst",
    "trans_depth",
    "response_body_len",
    "is_ftp_login",
    "ct_ftp_cmd",
    "ct_flw_http_mthd",
}

TARGET_RECALL = 0.95
RANDOM_STATE = 42


def choose_threshold(y_true, probabilities):
    """Choose the strictest threshold meeting the validation recall target."""
    candidates = np.unique(np.concatenate(([0.0], probabilities, [1.0])))
    acceptable = [
        float(value)
        for value in candidates
        if recall_score(y_true, probabilities >= value, zero_division=0)
        >= TARGET_RECALL
    ]
    if not acceptable:
        raise RuntimeError(
            f"No validation threshold reaches recall {TARGET_RECALL:.0%}"
        )
    return max(acceptable)


def main():
    if not SOURCE_MODEL.is_file():
        raise FileNotFoundError(f"Source model not found: {SOURCE_MODEL}")
    if not TRAINING_DATA.is_file():
        raise FileNotFoundError(f"Training dataset not found: {TRAINING_DATA}")

    source_package = joblib.load(SOURCE_MODEL)
    source_model = source_package["model"]
    source_features = list(source_model.feature_names_in_)
    features = [
        name for name in source_features if name not in UNOBSERVABLE_FEATURES
    ]
    categorical_features = [
        name for name in ("proto", "service", "state") if name in features
    ]

    dataset = pd.read_csv(TRAINING_DATA)
    X = dataset[features]
    y = dataset["label"].astype(int)
    X_fit, X_valid, y_fit, y_valid = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    classifier_params = source_model.named_steps["classifier"].get_params()
    classifier_params["n_jobs"] = -1
    preprocessor = source_model.named_steps["preprocessor"].__class__(
        transformers=[
            (
                "categorical",
                source_model.named_steps["preprocessor"].named_transformers_[
                    "categorical"
                ],
                categorical_features,
            ),
            (
                "numerical",
                "passthrough",
                [name for name in features if name not in categorical_features],
            ),
        ]
    )

    from sklearn.pipeline import Pipeline

    validation_model = Pipeline(
        [
            ("preprocessor", preprocessor),
            ("classifier", XGBClassifier(**classifier_params)),
        ]
    )
    validation_model.fit(X_fit, y_fit)
    validation_probabilities = validation_model.predict_proba(X_valid)[:, 1]
    threshold = choose_threshold(y_valid.to_numpy(), validation_probabilities)

    final_preprocessor = source_model.named_steps["preprocessor"].__class__(
        transformers=[
            (
                "categorical",
                source_model.named_steps["preprocessor"].named_transformers_[
                    "categorical"
                ],
                categorical_features,
            ),
            (
                "numerical",
                "passthrough",
                [name for name in features if name not in categorical_features],
            ),
        ]
    )
    model = Pipeline(
        [
            ("preprocessor", final_preprocessor),
            ("classifier", XGBClassifier(**classifier_params)),
        ]
    )
    model.fit(X, y)

    package = {
        "model": model,
        "model_name": "CyberShield XGBoost Live",
        "model_version": "1.0",
        "threshold": threshold,
        "target_classes": {0: "Normal", 1: "Attack"},
        "dataset": "UNSW-NB15",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "feature_count": len(features),
        "features": features,
        "excluded_unobservable_features": sorted(UNOBSERVABLE_FEATURES),
        "threshold_policy": {
            "method": "strictest threshold meeting validation recall target",
            "target_recall": TARGET_RECALL,
            "validation_recall": float(
                recall_score(
                    y_valid,
                    validation_probabilities >= threshold,
                    zero_division=0,
                )
            ),
            "random_state": RANDOM_STATE,
        },
    }

    OUTPUT_MODEL.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(package, OUTPUT_MODEL)
    print("Live model saved:", OUTPUT_MODEL)
    print("Model version:", package["model_version"])
    print("Model features:", len(features))
    print("Excluded fields:", len(UNOBSERVABLE_FEATURES))
    print("Decision threshold:", round(threshold, 6))
    print("Validation recall:", round(package["threshold_policy"]["validation_recall"], 4))


if __name__ == "__main__":
    main()
