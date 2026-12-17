"""Compare active RF and 42-feature XGBoost on one official held-out split."""

from pathlib import Path
import json

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


BASE = Path(__file__).resolve().parent.parent
TEST_FILE = BASE / "data" / "UNSW_NB15_testing-set.csv"
OUTPUT = BASE / "models" / "candidate_comparison" / "same_split_evaluation.json"
MODELS = {
    "Random Forest (active)": BASE / "models" / "cybershield_live_model_v1.joblib",
    "XGBoost (42-feature candidate)": BASE / "models" / "candidate_comparison" / "xgboost_42.joblib",
}
FIXED_THRESHOLDS = (0.50, 0.60, 0.70, 0.80, 0.85, 0.90, 0.95, 0.98)


def evaluate(package, frame, labels, categories):
    features = list(package["features"])
    inputs = frame[features].copy()
    for name, values in package.get("categorical_levels", {}).items():
        if name in inputs.columns:
            inputs[name] = pd.Categorical(
                inputs[name].fillna("-").astype(str).str.strip().str.lower(),
                categories=values,
            )
    scores = np.asarray(package["model"].predict_proba(inputs)[:, 1], dtype=float)
    threshold = float(package["threshold"])
    predictions = scores >= threshold
    metrics = {
        "threshold": threshold,
        "accuracy": float(accuracy_score(labels, predictions)),
        "precision": float(precision_score(labels, predictions, zero_division=0)),
        "recall": float(recall_score(labels, predictions, zero_division=0)),
        "f1": float(f1_score(labels, predictions, zero_division=0)),
        "roc_auc": float(roc_auc_score(labels, scores)),
        "false_positive_rate": float(np.mean(predictions[np.asarray(labels) == 0])),
        "rows": int(len(labels)),
        "thresholds_from_artifact": True,
        "attack_category_recall": {},
        "threshold_tradeoff": [],
    }
    for category in sorted(set(categories.astype(str)) - {"Normal", "nan", ""}):
        selection = np.asarray(categories.astype(str) == category)
        count = int(selection.sum())
        detected = int(np.sum(predictions[selection]))
        metrics["attack_category_recall"][category] = {
            "samples": count,
            "detected": detected,
            "recall": detected / count if count else None,
        }
    # Predetermined probability cutoffs give a descriptive test-set curve.
    # The active threshold was selected on a separate training validation split.
    cutoffs = sorted(set(FIXED_THRESHOLDS + (threshold,)))
    for cutoff in cutoffs:
        tuned_predictions = scores >= cutoff
        metrics["threshold_tradeoff"].append({
            "threshold": cutoff,
            "measured_test_fpr": float(np.mean(tuned_predictions[np.asarray(labels) == 0])),
            "test_precision": float(precision_score(labels, tuned_predictions, zero_division=0)),
            "test_recall": float(recall_score(labels, tuned_predictions, zero_division=0)),
            "test_f1": float(f1_score(labels, tuned_predictions, zero_division=0)),
            "is_validation_selected_model_threshold": bool(np.isclose(cutoff, threshold)),
            "use_for_threshold_selection": False,
        })
    return metrics


def main():
    if not TEST_FILE.is_file():
        raise FileNotFoundError(f"Official UNSW-NB15 test split not found: {TEST_FILE}")
    frame = pd.read_csv(TEST_FILE, low_memory=False)
    labels = frame["label"].astype(int).to_numpy()
    categories = frame["attack_cat"].fillna("Normal")
    report = {
        "dataset": "Official UNSW-NB15 testing split",
        "rows": int(len(frame)),
        "positive_label": "Attack",
        "comparison_note": "Same official held-out test records and labels for both artifacts. Thresholds in the curve are fixed in advance; stored model thresholds were calibrated on separate validation data. Live performance remains unmeasured.",
        "models": {},
    }
    for name, path in MODELS.items():
        package = joblib.load(path)
        report["models"][name] = {
            "artifact": str(path.relative_to(BASE)),
            "feature_count": len(package["features"]),
            **evaluate(package, frame, labels, categories),
        }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "output": str(OUTPUT),
        "rows": report["rows"],
        "models": {
            name: {key: values[key] for key in ("accuracy", "precision", "recall", "f1", "roc_auc", "false_positive_rate")}
            for name, values in report["models"].items()
        },
    }, indent=2))


if __name__ == "__main__":
    main()
