"""Train and compare UNSW-NB15 classifiers using its official train/test split."""

from datetime import datetime, timezone
from pathlib import Path
import json

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import OneHotEncoder
from sklearn.pipeline import Pipeline
from xgboost import XGBClassifier

BASE = Path(__file__).resolve().parent.parent
TRAIN = BASE / "data" / "UNSW_NB15_training-set.csv"
TEST = BASE / "data" / "UNSW_NB15_testing-set.csv"
OUT = BASE / "models" / "candidate_comparison"
TARGET_FPR = 0.01
SEED = 42


def threshold_at_fpr(y, scores, max_fpr=TARGET_FPR):
    negatives = scores[np.asarray(y) == 0]
    if len(negatives) == 0:
        raise ValueError("Validation split contains no benign flows")
    # Use the lowest score cutoff that meets the specified benign false-alarm rate.
    return float(np.quantile(negatives, 1.0 - max_fpr, method="higher"))


def measure(y, scores, threshold):
    pred = np.asarray(scores) >= threshold
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y, pred)),
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "false_positive_rate": float(fp / max(1, tn + fp)),
        "true_negative": int(tn), "false_positive": int(fp),
        "false_negative": int(fn), "true_positive": int(tp),
    }


def make_model(name, params):
    if name == "xgboost":
        return XGBClassifier(**params)
    if name == "random_forest":
        return RandomForestClassifier(**params)
    if name == "extra_trees":
        return ExtraTreesClassifier(**params)
    raise ValueError(name)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    train = pd.read_csv(TRAIN)
    test = pd.read_csv(TEST)
    categorical = ["proto", "service", "state"]
    features_42 = [c for c in train.columns if c not in {"id", "attack_cat", "label"}]
    features_29 = [c for c in features_42 if c not in {
        "ct_srv_src", "ct_state_ttl", "ct_dst_ltm", "ct_src_dport_ltm",
        "ct_dst_sport_ltm", "ct_dst_src_ltm", "is_ftp_login", "ct_ftp_cmd",
        "ct_flw_http_mthd", "ct_src_ltm", "ct_srv_dst", "trans_depth",
        "response_body_len",
    }]
    y = train.label.astype(int)
    y_test = test.label.astype(int)
    fit_idx, val_idx = train_test_split(
        np.arange(len(train)), test_size=0.2, random_state=SEED, stratify=y
    )
    definitions = [
        ("xgboost_42", "xgboost", features_42, {
            "n_estimators": 420, "max_depth": 8, "learning_rate": 0.08,
            "subsample": 0.85, "colsample_bytree": 0.85,
            "objective": "binary:logistic", "eval_metric": "logloss",
            "tree_method": "hist", "n_jobs": -1, "random_state": SEED,
        }),
        ("random_forest_42", "random_forest", features_42, {
            "n_estimators": 240, "max_depth": 28, "min_samples_leaf": 2,
            "class_weight": "balanced_subsample", "n_jobs": -1,
            "random_state": SEED,
        }),
        ("extra_trees_42", "extra_trees", features_42, {
            "n_estimators": 240, "max_depth": 28, "min_samples_leaf": 2,
            "class_weight": "balanced", "n_jobs": -1,
            "random_state": SEED,
        }),
    ]

    reports = []
    for name, kind, features, params in definitions:
        print(f"Training {name} on {len(features)} UNSW-NB15 fields", flush=True)
        prep = ColumnTransformer([
            ("categorical", OneHotEncoder(handle_unknown="ignore"), categorical),
            ("numerical", "passthrough", [f for f in features if f not in categorical]),
        ])
        X_fit = prep.fit_transform(train.iloc[fit_idx][features])
        X_val = prep.transform(train.iloc[val_idx][features])
        X_test = prep.transform(test[features])
        model = make_model(kind, params)
        model.fit(X_fit, y.iloc[fit_idx])
        val_scores = model.predict_proba(X_val)[:, 1]
        threshold = threshold_at_fpr(y.iloc[val_idx].to_numpy(), val_scores)
        validation = measure(y.iloc[val_idx], val_scores, threshold)
        final_prep = ColumnTransformer([
            ("categorical", OneHotEncoder(handle_unknown="ignore"), categorical),
            ("numerical", "passthrough", [f for f in features if f not in categorical]),
        ])
        X_train_all = final_prep.fit_transform(train[features])
        X_test = final_prep.transform(test[features])
        final_model = make_model(kind, params)
        final_model.fit(X_train_all, y)
        test_scores = final_model.predict_proba(X_test)[:, 1]
        test_metrics = measure(y_test, test_scores, threshold)
        predictor = Pipeline([("preprocessor", final_prep), ("classifier", final_model)])
        package = {
            "model": predictor,
            "model_name": f"CyberShield {kind.replace('_', ' ').title()} Live (UNSW-NB15, 42 features)",
            "model_version": "2.0", "threshold": threshold,
            "target_classes": {0: "Normal", 1: "Attack"},
            "dataset": "Official UNSW-NB15 training/testing split",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "feature_count": len(features), "features": features,
            "threshold_policy": {"method": "validation false-positive-rate cap", "target_fpr": TARGET_FPR,
                                 "validation": validation},
            "held_out_test": test_metrics,
        }
        model_file = OUT / f"{name}.joblib"
        joblib.dump(package, model_file)
        reports.append({"candidate": name, "model_file": str(model_file),
                        "feature_count": len(features), "validation": validation,
                        "held_out_test": test_metrics})
        print(json.dumps(reports[-1]), flush=True)

    (OUT / "results.json").write_text(json.dumps(reports, indent=2) + "\n")
    pd.DataFrame([{"candidate": r["candidate"], **{f"test_{k}": v for k, v in r["held_out_test"].items()}}
                  for r in reports]).to_csv(OUT / "results.csv", index=False)
    print(f"Comparison saved under {OUT}", flush=True)


if __name__ == "__main__":
    main()
