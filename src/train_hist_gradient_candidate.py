"""Train an independent HistGradientBoosting candidate on raw UNSW-NB15.

The artifact is written under candidate_comparison and is not loaded by the API.
"""

from datetime import datetime, timezone
from pathlib import Path
import json
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))
from src.train_full_unsw_xgboost import (  # noqa: E402
    TRAIN_FILES, TEST_FILE, columns_from_metadata, read_raw, IGNORE, TARGET_FPR,
)

OUT = BASE / "models" / "candidate_comparison" / "hist_gradient_full_raw_42.joblib"
REPORT = BASE / "models" / "candidate_comparison" / "hist_gradient_results.json"
SEED = 42
SAMPLE_SIZE = 600_000
CATEGORICAL = {"proto", "service", "state"}


def read_xy(paths, columns, features):
    frame = pd.concat([read_raw(path, columns) for path in paths], ignore_index=True)
    X = frame[features].copy()
    y = pd.to_numeric(frame["label"], errors="coerce").fillna(0).astype(int)
    for name in features:
        if name in CATEGORICAL:
            X[name] = X[name].fillna("-").astype(str).str.strip().str.lower()
        else:
            X[name] = pd.to_numeric(X[name], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
    return X, y


def convert_categories(X, categories):
    for name in CATEGORICAL:
        X[name] = pd.Categorical(X[name], categories=categories[name])
    return X


def build_model():
    return HistGradientBoostingClassifier(
        loss="log_loss", learning_rate=0.08, max_iter=180,
        max_leaf_nodes=31, min_samples_leaf=30,
        l2_regularization=0.5, early_stopping=True,
        validation_fraction=0.1, n_iter_no_change=12,
        categorical_features="from_dtype", random_state=SEED,
    )


def evaluate(y, scores, threshold):
    predicted = scores >= threshold
    tn, fp, fn, tp = confusion_matrix(y, predicted, labels=[0, 1]).ravel()
    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y, predicted)),
        "precision": float(precision_score(y, predicted, zero_division=0)),
        "recall": float(recall_score(y, predicted, zero_division=0)),
        "f1": float(f1_score(y, predicted, zero_division=0)),
        "false_positive_rate": float(fp / max(1, tn + fp)),
        "true_negative": int(tn), "false_positive": int(fp),
        "false_negative": int(fn), "true_positive": int(tp),
    }


def main():
    cols = columns_from_metadata()
    train_paths = [path for path in TRAIN_FILES]
    raw = pd.concat([read_raw(path, cols) for path in train_paths], ignore_index=True)
    features = [name for name in raw.columns if name not in IGNORE]
    expected = joblib.load(BASE / "models" / "cybershield_live_model_v1.joblib")["features"]
    if set(features) != set(expected) or len(features) != 42:
        raise ValueError("Raw UNSW data does not match the live 42-feature schema")
    features = list(expected)
    full_X = raw[features].copy()
    full_y = pd.to_numeric(raw["label"], errors="coerce").fillna(0).astype(int)
    for name in features:
        if name in CATEGORICAL:
            full_X[name] = full_X[name].fillna("-").astype(str).str.strip().str.lower()
        else:
            full_X[name] = pd.to_numeric(full_X[name], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
    categories = {name: sorted(full_X[name].unique().tolist()) for name in CATEGORICAL}
    full_X = convert_categories(full_X, categories)
    sample_idx, _ = train_test_split(
        np.arange(len(full_y)), train_size=min(SAMPLE_SIZE, len(full_y)),
        random_state=SEED, stratify=full_y,
    )
    X_sample, y_sample = full_X.iloc[sample_idx].copy(), full_y.iloc[sample_idx].copy()
    fit_idx, val_idx = train_test_split(
        np.arange(len(y_sample)), test_size=0.15, random_state=SEED, stratify=y_sample
    )
    validation_model = build_model()
    validation_model.fit(X_sample.iloc[fit_idx], y_sample.iloc[fit_idx])
    validation_scores = validation_model.predict_proba(X_sample.iloc[val_idx])[:, 1]
    benign = validation_scores[y_sample.iloc[val_idx].to_numpy() == 0]
    threshold = float(np.quantile(benign, 1 - TARGET_FPR, method="higher"))
    validation_metrics = evaluate(y_sample.iloc[val_idx].to_numpy(), validation_scores, threshold)
    del validation_model, validation_scores

    model = build_model()
    model.fit(X_sample, y_sample)
    test = read_raw(TEST_FILE, cols)
    X_test = test[features].copy()
    y_test = pd.to_numeric(test["label"], errors="coerce").fillna(0).astype(int)
    for name in features:
        if name in CATEGORICAL:
            X_test[name] = X_test[name].fillna("-").astype(str).str.strip().str.lower()
        else:
            X_test[name] = pd.to_numeric(X_test[name], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
    X_test = convert_categories(X_test, categories)
    test_scores = model.predict_proba(X_test)[:, 1]
    test_metrics = evaluate(y_test.to_numpy(), test_scores, threshold)
    package = {
        "model": model,
        "model_name": "CyberShield HistGradientBoosting Candidate (UNSW-NB15, 42 features)",
        "model_version": "hist-gradient-candidate-1",
        "threshold": threshold,
        "target_classes": {0: "Normal", 1: "Attack"},
        "dataset": "Official UNSW-NB15 raw files 1-3, stratified 600,000-row sample; raw file 4 held out",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "feature_count": 42, "features": features,
        "categorical_levels": categories,
        "threshold_policy": {"method": "validation false-positive-rate cap", "target_fpr": TARGET_FPR, "validation": validation_metrics},
        "held_out_test": test_metrics,
        "training_rows": int(len(X_sample)), "test_rows": int(len(X_test)),
        "validation_is_disjoint_from_fit": True,
        "iterations_used": int(model.n_iter_),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(package, OUT)
    report = {"model_file": str(OUT), "feature_count": 42, "training_rows": len(X_sample), "test_rows": len(X_test), "iterations_used": int(model.n_iter_), "validation": validation_metrics, "held_out_test": test_metrics}
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
