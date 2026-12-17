"""Build the training-domain profile used to abstain on out-of-domain flows."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd


BASE = Path(__file__).resolve().parent.parent
TRAINING_DATA = BASE / "data" / "UNSW_NB15_training-set.csv"
MODEL = BASE / "models" / "cybershield_live_model_v1.joblib"
OUTPUT = BASE / "models" / "unsw_nb15_live_feature_profile.json"
CATEGORICAL = {"proto", "service", "state"}


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_profile():
    if not TRAINING_DATA.is_file():
        raise FileNotFoundError(f"UNSW training data not found: {TRAINING_DATA}")
    package = joblib.load(MODEL)
    features = list(package["features"])
    frame = pd.read_csv(TRAINING_DATA, usecols=features, low_memory=False)
    profile = {
        "profile_version": "1.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "dataset": "UNSW-NB15 official training split",
        "training_rows": int(len(frame)),
        "training_sha256": sha256_file(TRAINING_DATA),
        "model_name": package.get("model_name"),
        "model_version": package.get("model_version"),
        "feature_pipeline_version": "2.0.0",
        "feature_count": len(features),
        "features": {},
    }
    for name in features:
        values = frame[name]
        if name in CATEGORICAL:
            levels = sorted(values.fillna("-").astype(str).str.strip().str.lower().unique().tolist())
            profile["features"][name] = {"type": "categorical", "levels": levels}
            continue
        numeric = pd.to_numeric(values, errors="coerce").replace([np.inf, -np.inf], np.nan).dropna()
        if numeric.empty:
            raise ValueError(f"Training feature {name} contains no finite values")
        lower, upper = numeric.quantile([0.001, 0.999]).tolist()
        profile["features"][name] = {
            "type": "numeric",
            "min": float(numeric.min()),
            "max": float(numeric.max()),
            "q001": float(lower),
            "q999": float(upper),
        }
    OUTPUT.write_text(json.dumps(profile, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return profile


if __name__ == "__main__":
    result = build_profile()
    print(json.dumps({
        "output": str(OUTPUT),
        "training_rows": result["training_rows"],
        "feature_count": result["feature_count"],
        "training_sha256": result["training_sha256"],
    }, indent=2))
