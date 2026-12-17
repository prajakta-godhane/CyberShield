"""Train an isolated XGBoost candidate on the full raw UNSW-NB15 training files.

The file numbered 4 is reserved as the candidate's held-out test set. This
script never replaces the model currently loaded by the live API.
"""

from datetime import datetime, timezone
from pathlib import Path
import json

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder
from xgboost import XGBClassifier


BASE = Path(__file__).resolve().parent.parent
FEATURE_INFO = BASE / "data" / "NUSW-NB15_features.csv"
TRAIN_FILES = [BASE / "data" / f"UNSW-NB15_{index}.csv" for index in (1, 2, 3)]
TEST_FILE = BASE / "data" / "UNSW-NB15_4.csv"
OUT = BASE / "models" / "candidate_comparison" / "xgboost_full_raw_42.joblib"
REPORT = BASE / "models" / "candidate_comparison" / "full_raw_results.json"
SEED = 42
TARGET_FPR = 0.01

RAW_RENAME = {
    "Sload": "sload", "Dload": "dload", "Spkts": "spkts", "Dpkts": "dpkts",
    "smeansz": "smean", "dmeansz": "dmean", "Sjit": "sjit", "Djit": "djit",
    "Sintpkt": "sinpkt", "Dintpkt": "dinpkt", "res_bdy_len": "response_body_len",
    "Label": "label",
}
IGNORE = {"srcip", "sport", "dstip", "dsport", "stime", "ltime", "attack_cat", "label"}
CATEGORICAL = ["proto", "service", "state"]


def columns_from_metadata():
    info = pd.read_csv(FEATURE_INFO, encoding="cp1252")
    return (
        info["Name"].dropna().astype(str).str.strip()
        .str.replace("ct_src_ ltm", "ct_src_ltm", regex=False).tolist()
    )


def read_raw(path, columns):
    frame = pd.read_csv(path, header=None, names=columns, low_memory=False)
    frame = frame.rename(columns=RAW_RENAME)
    frame.columns = [str(name).lower() for name in frame.columns]
    frame["rate"] = np.divide(
        pd.to_numeric(frame["spkts"], errors="coerce")
        + pd.to_numeric(frame["dpkts"], errors="coerce"),
        pd.to_numeric(frame["dur"], errors="coerce").replace(0, np.nan),
    )
    return frame


def choose_threshold(labels, scores):
    benign_scores = scores[np.asarray(labels) == 0]
    return float(np.quantile(benign_scores, 1 - TARGET_FPR, method="higher"))


def metrics(labels, scores, cutoff):
    predicted = np.asarray(scores) >= cutoff
    tn, fp, fn, tp = confusion_matrix(labels, predicted, labels=[0, 1]).ravel()
    return {
        "threshold": float(cutoff),
        "accuracy": float(accuracy_score(labels, predicted)),
        "precision": float(precision_score(labels, predicted, zero_division=0)),
        "recall": float(recall_score(labels, predicted, zero_division=0)),
        "f1": float(f1_score(labels, predicted, zero_division=0)),
        "false_positive_rate": float(fp / max(1, tn + fp)),
        "true_negative": int(tn), "false_positive": int(fp),
        "false_negative": int(fn), "true_positive": int(tp),
    }


def prepare(frame, features):
    X = frame[features].copy()
    for name in CATEGORICAL:
        X[name] = X[name].fillna("-").astype(str).str.strip().str.lower()
    for name in features:
        if name not in CATEGORICAL:
            X[name] = pd.to_numeric(X[name], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
    return X, pd.to_numeric(frame["label"], errors="coerce").fillna(0).astype(int)


def make_pipeline(features):
    numeric = [name for name in features if name not in CATEGORICAL]
    transformer = ColumnTransformer([
        ("categorical", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL),
        ("numerical", "passthrough", numeric),
    ])
    classifier = XGBClassifier(
        n_estimators=420, max_depth=8, learning_rate=0.08,
        subsample=0.85, colsample_bytree=0.85,
        objective="binary:logistic", eval_metric="logloss",
        tree_method="hist", n_jobs=-1, random_state=SEED,
    )
    return Pipeline([("preprocessor", transformer), ("classifier", classifier)])


def main():
    if not TEST_FILE.is_file() or any(not path.is_file() for path in TRAIN_FILES):
        raise FileNotFoundError("The four raw UNSW-NB15 CSV files are required.")
    raw_columns = columns_from_metadata()
    train = pd.concat([read_raw(path, raw_columns) for path in TRAIN_FILES], ignore_index=True)
    test = read_raw(TEST_FILE, raw_columns)
    features = [name for name in train.columns if name not in IGNORE]
    expected = joblib.load(BASE / "models" / "cybershield_live_model_v1.joblib")["features"]
    if set(features) != set(expected) or len(features) != 42:
        raise ValueError(f"Raw UNSW feature mapping mismatch: got {len(features)} fields")
    features = list(expected)
    X, y = prepare(train, features)
    X_test, y_test = prepare(test, features)
    fit_idx, validation_idx = train_test_split(
        np.arange(len(y)), test_size=0.15, random_state=SEED, stratify=y
    )

    validation_model = make_pipeline(features)
    validation_model.fit(X.iloc[fit_idx], y.iloc[fit_idx])
    validation_scores = validation_model.predict_proba(X.iloc[validation_idx])[:, 1]
    threshold = choose_threshold(y.iloc[validation_idx].to_numpy(), validation_scores)
    validation_metrics = metrics(y.iloc[validation_idx], validation_scores, threshold)
    del validation_model, validation_scores

    final_model = make_pipeline(features)
    final_model.fit(X, y)
    test_scores = final_model.predict_proba(X_test)[:, 1]
    held_out_metrics = metrics(y_test, test_scores, threshold)
    package = {
        "model": final_model,
        "model_name": "CyberShield XGBoost Candidate (full raw UNSW-NB15, 42 features)",
        "model_version": "full-unsw-candidate-1",
        "threshold": threshold,
        "target_classes": {0: "Normal", 1: "Attack"},
        "dataset": "Official UNSW-NB15 raw files 1-3 for training; file 4 held out",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "feature_count": len(features), "features": features,
        "threshold_policy": {
            "method": "validation false-positive-rate cap",
            "target_fpr": TARGET_FPR, "validation": validation_metrics,
        },
        "held_out_test": held_out_metrics,
        "training_rows": int(len(train)), "test_rows": int(len(test)),
        "validation_is_disjoint_from_fit": True,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(package, OUT)
    report = {
        "model_file": str(OUT), "feature_count": len(features),
        "training_rows": len(train), "test_rows": len(test),
        "validation": validation_metrics, "held_out_test": held_out_metrics,
    }
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
