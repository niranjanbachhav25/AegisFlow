"""
AegisFlow — XGBoost Multi-Class Threat Detection Trainer (CSE-CIC-IDS2018)
Trains an XGBoost classifier on the Parquet datasets in ../../Datasets/ and
exports backend/ml_service/model.pkl + backend/ml_service/model_metrics.json.

Run locally:
    python backend/ml_service/train_xgboost.py
"""
import argparse
import json
import os
import pickle
import time
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASETS_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "..", "Datasets"))
MODEL_OUT = os.path.join(BASE_DIR, "model.pkl")
MODELS_DIR = os.path.join(BASE_DIR, "models")
METRICS_OUT = os.path.join(BASE_DIR, "model_metrics.json")

# 20 flow-level features present in CSE-CIC-IDS2018 & mappable from live HTTP request windows
FEATURE_COLS = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Fwd Packets Length Total",
    "Bwd Packets Length Total",
    "Fwd Packet Length Max",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Packet Length Mean",
    "Avg Packet Size",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
]

CLASS_NAMES = ["Benign", "Brute Force", "DDoS / DoS", "Web Attack"]

LABEL_MAP = {
    "Benign": 0,
    "SSH-Bruteforce": 1,
    "FTP-BruteForce": 1,
    "Brute Force -Web": 1,
    "DDoS attacks-LOIC-HTTP": 2,
    "DDOS attack-HOIC": 2,
    "DDOS attack-LOIC-UDP": 2,
    "DoS attacks-Hulk": 2,
    "DoS attacks-GoldenEye": 2,
    "DoS attacks-Slowloris": 2,
    "DoS attacks-SlowHTTPTest": 2,
    "SQL Injection": 3,
    "Brute Force -XSS": 3,
}

PARQUET_FILES = [
    ("Bruteforce-Wednesday-14-02-2018_TrafficForML_CICFlowMeter.parquet", 15000, 20000),
    ("Web1-Thursday-22-02-2018_TrafficForML_CICFlowMeter.parquet", 8000, 20000),
    ("Web2-Friday-23-02-2018_TrafficForML_CICFlowMeter.parquet", 8000, 20000),
    ("DDoS1-Tuesday-20-02-2018_TrafficForML_CICFlowMeter.parquet", 8000, 15000),
    ("DDoS2-Wednesday-21-02-2018_TrafficForML_CICFlowMeter.parquet", 8000, 15000),
    ("DoS1-Thursday-15-02-2018_TrafficForML_CICFlowMeter.parquet", 5000, 10000),
    ("DoS2-Friday-16-02-2018_TrafficForML_CICFlowMeter.parquet", 5000, 10000),
]


def load_and_prepare_dataset():
    frames = []
    cols_to_read = FEATURE_COLS + ["Label"]

    for fname, max_benign, max_attack in PARQUET_FILES:
        fpath = os.path.join(DATASETS_DIR, fname)
        if not os.path.exists(fpath):
            print(f"[SKIP] Missing: {fname}")
            continue

        print(f"[LOAD] {fname} ...")
        df = pd.read_parquet(fpath, columns=cols_to_read)
        df = df[df["Label"].isin(LABEL_MAP.keys())].copy()
        df["target"] = df["Label"].map(LABEL_MAP)

        benign_df = df[df["target"] == 0]
        attack_df = df[df["target"] != 0]

        if len(benign_df) > max_benign:
            benign_df = benign_df.sample(n=max_benign, random_state=42)

        # Keep ALL rare Web Attack rows (SQLi/XSS), sample larger attack classes evenly
        rare_web = attack_df[attack_df["target"] == 3]
        other_atk = attack_df[attack_df["target"] != 3]
        if len(other_atk) > max_attack:
            other_atk = other_atk.sample(n=max_attack, random_state=42)

        frames.extend([benign_df, other_atk, rare_web])

    if not frames:
        raise RuntimeError(f"No Parquet datasets found in {DATASETS_DIR}")

    full_df = pd.concat(frames, ignore_index=True)

    # Clean infinities & missing values
    full_df.replace([np.inf, -np.inf], np.nan, inplace=True)
    full_df.dropna(subset=FEATURE_COLS + ["target"], inplace=True)
    full_df = full_df.sample(frac=1.0, random_state=42).reset_index(drop=True)
    return full_df


def train(version="v1.0"):
    t0 = time.time()
    df = load_and_prepare_dataset()
    print(f"\n[DATASET] Total cleaned rows: {len(df)}")
    print("Class distribution:")
    for idx, name in enumerate(CLASS_NAMES):
        print(f"  {idx} ({name}): {(df['target'] == idx).sum()}")

    X = df[FEATURE_COLS].astype(np.float32)
    y = df["target"].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # Upsample rare Web Attack class ONLY inside training split (prevents test data leakage)
    train_df = X_train.copy()
    train_df["target"] = y_train
    web_train = train_df[train_df["target"] == 3]
    if 0 < len(web_train) < 3000:
        repeat_factor = max(1, 3000 // len(web_train))
        train_df = pd.concat([train_df] + [web_train] * repeat_factor, ignore_index=True)
        train_df = train_df.sample(frac=1.0, random_state=42).reset_index(drop=True)
        X_train = train_df[FEATURE_COLS].astype(np.float32)
        y_train = train_df["target"].astype(int)

    model = XGBClassifier(
        n_estimators=180,
        max_depth=6,
        learning_rate=0.12,
        subsample=0.85,
        colsample_bytree=0.85,
        objective="multi:softprob",
        num_class=len(CLASS_NAMES),
        eval_metric="mlogloss",
        tree_method="hist",
        random_state=42,
        n_jobs=-1,
    )

    print("\n[TRAIN] Fitting XGBClassifier...")
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred, average="weighted", zero_division=0))
    rec = float(recall_score(y_test, y_pred, average="weighted", zero_division=0))
    f1 = float(f1_score(y_test, y_pred, average="weighted", zero_division=0))
    cm = confusion_matrix(y_test, y_pred).tolist()
    report = classification_report(y_test, y_pred, target_names=CLASS_NAMES, output_dict=True, zero_division=0)

    print(f"\n[EVAL] Accuracy : {acc * 100:.2f}%")
    print(f"[EVAL] Precision: {prec * 100:.2f}%")
    print(f"[EVAL] Recall   : {rec * 100:.2f}%")
    print(f"[EVAL] F1-Score : {f1 * 100:.2f}%")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=CLASS_NAMES, zero_division=0))

    benign_row = cm[0] if cm and len(cm[0]) > 0 else []
    benign_total = sum(benign_row)
    fpr_pct = round(((benign_total - benign_row[0]) / benign_total) * 100, 2) if benign_total > 0 else 0.0

    elapsed = round(time.time() - t0, 2)
    metrics_payload = {
        "dataset": "CSE-CIC-IDS2018 (Parquet)",
        "algorithm": "XGBoost (XGBClassifier multi:softprob)",
        "total_rows": int(len(df)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "training_seconds": elapsed,
        "accuracy_pct": round(acc * 100, 2),
        "precision_pct": round(prec * 100, 2),
        "recall_pct": round(rec * 100, 2),
        "f1_pct": round(f1 * 100, 2),
        "false_positive_rate_pct": fpr_pct,
        "classes": CLASS_NAMES,
        "features": FEATURE_COLS,
        "confusion_matrix": cm,
        "per_class": {
            cls: {
                "precision_pct": round(report[cls]["precision"] * 100, 2),
                "recall_pct": round(report[cls]["recall"] * 100, 2),
                "f1_pct": round(report[cls]["f1-score"] * 100, 2),
                "support": int(report[cls]["support"]),
            }
            for cls in CLASS_NAMES
            if cls in report
        },
    }

    bundle = {
        "model": model,
        "features": FEATURE_COLS,
        "classes": CLASS_NAMES,
        "metrics": metrics_payload,
    }

    with open(MODEL_OUT, "wb") as f:
        pickle.dump(bundle, f)

    os.makedirs(MODELS_DIR, exist_ok=True)
    versioned_out = os.path.join(MODELS_DIR, f"xgb-{version}.pkl")
    bundle["version"] = version
    with open(versioned_out, "wb") as f:
        pickle.dump(bundle, f)

    with open(METRICS_OUT, "w", encoding="utf-8") as f:
        json.dump(metrics_payload, f, indent=2)

    print(f"[SAVED] Model     -> {MODEL_OUT}")
    print(f"[SAVED] Versioned -> {versioned_out}")
    print(f"[SAVED] Metrics   -> {METRICS_OUT}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train AegisFlow XGBoost model bundle")
    parser.add_argument("--version", default="v1.0", help="Version tag for backend/ml_service/models/xgb-<version>.pkl")
    args = parser.parse_args()
    train(version=args.version)
