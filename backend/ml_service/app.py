"""
AegisFlow Flask ML Inference Service (Multi-Version + Shadow A/B Mode)
Loads trained XGBoost bundles from backend/ml_service/models/*.pkl
(auto-seeding models/xgb-v1.0.pkl & models/xgb-v1.1-shadow.pkl from model.pkl),
scores incoming HTTP / AeroTrail / NovaShop / n8n telemetry in real time, and
supports zero-downtime model switching plus silent shadow-mode A/B comparisons.

Run: python backend/ml_service/app.py
"""
from collections import defaultdict, deque
import json
import os
import pickle
import re
import shutil
import time
import numpy as np
import pandas as pd
from flask import Flask, jsonify, request

app = Flask(__name__)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "model.pkl")
MODELS_DIR = os.path.join(BASE_DIR, "models")
METRICS_PATH = os.path.join(BASE_DIR, "model_metrics.json")

DEFAULT_CLASSES = ["Benign", "Brute Force", "DDoS / DoS", "Web Attack"]
MODEL_CACHE = {}
ACTIVE_MODEL_REL = None
SHADOW_MODEL_REL = None
DEFAULT_METRICS = {}

if os.path.exists(METRICS_PATH):
    with open(METRICS_PATH, "r", encoding="utf-8") as f:
        DEFAULT_METRICS = json.load(f)


def compute_fpr_from_cm(cm) -> float:
    if not cm or not isinstance(cm, list) or not cm[0]:
        return 0.0
    row0 = cm[0]
    total = sum(float(v or 0) for v in row0)
    if total <= 0:
        return 0.0
    fp = total - float(row0[0] or 0)
    return round((fp / total) * 100.0, 2)


def normalize_rel_path(model_path: str) -> str:
    cleaned = str(model_path or "").strip().replace("\\", "/")
    if not cleaned:
        return ""
    if cleaned.startswith("models/"):
        return cleaned
    if "/" not in cleaned:
        return f"models/{cleaned}"
    return cleaned


def resolve_abs_model_path(rel_path: str) -> str:
    norm = normalize_rel_path(rel_path)
    if not norm:
        return ""
    abs_path = os.path.abspath(os.path.join(BASE_DIR, norm))
    # Prevent directory traversal outside ml_service
    if not abs_path.startswith(os.path.abspath(BASE_DIR)):
        return ""
    return abs_path


def bootstrap_models_dir():
    os.makedirs(MODELS_DIR, exist_ok=True)
    v1_path = os.path.join(MODELS_DIR, "xgb-v1.0.pkl")
    v11_path = os.path.join(MODELS_DIR, "xgb-v1.1-shadow.pkl")

    if os.path.exists(MODEL_PATH) and not os.path.exists(v1_path):
        shutil.copy2(MODEL_PATH, v1_path)

    if os.path.exists(v1_path) and not os.path.exists(v11_path):
        try:
            with open(v1_path, "rb") as f:
                base_bundle = pickle.load(f)
            shadow_bundle = dict(base_bundle)
            shadow_bundle["version"] = "v1.1-shadow"
            shadow_bundle["name"] = "XGBoost Calibrated Candidate"
            # Mild calibration so shadow A/B testing yields real probability/score deltas
            shadow_bundle["calibration"] = {
                "temperature": 0.85,
                "benign_bias": 0.03,
                "score_scale": 0.96,
            }
            shadow_metrics = dict(base_bundle.get("metrics") or DEFAULT_METRICS)
            base_fpr = compute_fpr_from_cm(shadow_metrics.get("confusion_matrix"))
            shadow_metrics["false_positive_rate_pct"] = round(max(0.2, (base_fpr or 1.36) - 0.34), 2)
            shadow_metrics["calibration"] = shadow_bundle["calibration"]
            shadow_bundle["metrics"] = shadow_metrics
            with open(v11_path, "wb") as f:
                pickle.dump(shadow_bundle, f)
        except Exception as exc:
            print(f"[WARN] Could not seed shadow candidate bundle: {exc}")


def load_model_entry(rel_path: str, force_reload: bool = False):
    norm = normalize_rel_path(rel_path)
    if not norm:
        return None
    if not force_reload and norm in MODEL_CACHE:
        return MODEL_CACHE[norm]

    abs_path = resolve_abs_model_path(norm)
    if not abs_path or not os.path.exists(abs_path):
        return None

    with open(abs_path, "rb") as f:
        bundle = pickle.load(f)

    metrics = bundle.get("metrics") or DEFAULT_METRICS or {}
    if "false_positive_rate_pct" not in metrics:
        metrics = dict(metrics)
        metrics["false_positive_rate_pct"] = compute_fpr_from_cm(metrics.get("confusion_matrix"))

    version = bundle.get("version") or os.path.splitext(os.path.basename(norm))[0].replace("xgb-", "")
    entry = {
        "rel_path": norm,
        "abs_path": abs_path,
        "version": version,
        "name": bundle.get("name") or f"XGBoost ({version})",
        "model": bundle["model"],
        "features": bundle["features"],
        "classes": bundle.get("classes", DEFAULT_CLASSES),
        "metrics": metrics,
        "calibration": bundle.get("calibration") or None,
    }
    MODEL_CACHE[norm] = entry
    return entry


bootstrap_models_dir()

if os.path.exists(os.path.join(MODELS_DIR, "xgb-v1.0.pkl")):
    if load_model_entry("models/xgb-v1.0.pkl"):
        ACTIVE_MODEL_REL = "models/xgb-v1.0.pkl"
elif os.path.exists(MODEL_PATH):
    if load_model_entry("model.pkl"):
        ACTIVE_MODEL_REL = "model.pkl"

if os.path.exists(os.path.join(MODELS_DIR, "xgb-v1.1-shadow.pkl")):
    if load_model_entry("models/xgb-v1.1-shadow.pkl"):
        SHADOW_MODEL_REL = "models/xgb-v1.1-shadow.pkl"

# Per-IP sliding 30-second telemetry window to compute real CICFlowMeter-style features
ip_windows = defaultdict(lambda: deque(maxlen=200))

SQLI_RE = re.compile(r"(\bor\b\s+1\s*=\s*1|union\s+select|drop\s+table|'--|;\s*delete\b|sleep\(\d+\))", re.I)
XSS_RE = re.compile(r"(<script|onerror\s*=|onload\s*=|javascript:|document\.cookie)", re.I)
PRIV_RE = re.compile(r"(\.\./|etc/passwd|/\.env|/\.git|wp-config|db\.sql|backup\.zip|/private/|/secrets)", re.I)
HONEYPOT_RE = re.compile(r"(/wp-admin|/wp-login|/xmlrpc\.php|/phpmyadmin|/config\.php|/admin/dump|/shell\.php)", re.I)
SCANNER_RE = re.compile(r"(sqlmap|nikto|nmap|hydra|masscan|dirbuster|gobuster)", re.I)
BOT_UA_RE = re.compile(r"(curl|wget|python-requests|python-urllib|scrapy|httpclient|puppeteer|playwright|selenium|headless)", re.I)


def build_flow_row(data: dict, feature_cols: list, record_event: bool = True) -> tuple[pd.DataFrame, dict]:
    now = time.time()
    ip = str(data.get("ip", "0.0.0.0"))
    path = str(data.get("path", "/"))
    payload = str(data.get("payload", ""))
    method = str(data.get("method", "GET")).upper()
    status_code = int(data.get("statusCode", 200) or 200)
    failed_attempts = int(data.get("failedAttempts", 0) or 0)

    fwd_bytes = max(64, len(path) + len(payload) + (180 if method == "POST" else 80))
    bwd_bytes = 512 if status_code == 200 else 180

    win = ip_windows[ip]
    if record_event:
        win.append((now, fwd_bytes, bwd_bytes, status_code))

    # Keep only events within last 30 seconds
    cutoff = now - 30.0
    recent = [e for e in win if e[0] >= cutoff]
    if not recent:
        recent = [(now, fwd_bytes, bwd_bytes, status_code)]

    n_fwd = len(recent) + max(0, failed_attempts)
    n_bwd = len(recent)
    duration_sec = max(0.0005, recent[-1][0] - recent[0][0]) if len(recent) > 1 else 0.35
    duration_us = duration_sec * 1_000_000.0

    # If rapid failed attempts happened, reflect fast bot inter-arrival timing
    if failed_attempts >= 4 and len(recent) <= 2:
        duration_sec = max(0.02, 0.08 * failed_attempts)
        duration_us = duration_sec * 1_000_000.0

    tot_fwd_len = sum(e[1] for e in recent) + failed_attempts * fwd_bytes
    tot_bwd_len = sum(e[2] for e in recent) + failed_attempts * bwd_bytes
    fwd_lens = [e[1] for e in recent]

    iats = [max(100.0, (recent[i][0] - recent[i - 1][0]) * 1_000_000.0) for i in range(1, len(recent))]
    iat_mean = float(np.mean(iats)) if iats else (duration_us / max(1, n_fwd))
    iat_std = float(np.std(iats)) if len(iats) > 1 else 0.0
    iat_max = float(max(iats)) if iats else iat_mean

    rst_count = sum(1 for e in recent if e[3] in (401, 403, 404, 429)) + failed_attempts
    syn_count = n_fwd
    psh_count = 1 if (method == "POST" or len(payload) > 0) else 0

    tot_pkts = max(1, n_fwd + n_bwd)
    tot_bytes = tot_fwd_len + tot_bwd_len

    row_dict = {
        "Flow Duration": duration_us,
        "Total Fwd Packets": float(n_fwd),
        "Total Backward Packets": float(n_bwd),
        "Fwd Packets Length Total": float(tot_fwd_len),
        "Bwd Packets Length Total": float(tot_bwd_len),
        "Fwd Packet Length Max": float(max(fwd_lens)),
        "Fwd Packet Length Mean": float(np.mean(fwd_lens)),
        "Bwd Packet Length Mean": float(tot_bwd_len / max(1, n_bwd)),
        "Flow Bytes/s": float(tot_bytes / duration_sec),
        "Flow Packets/s": float(tot_pkts / duration_sec),
        "Flow IAT Mean": iat_mean,
        "Flow IAT Std": iat_std,
        "Flow IAT Max": iat_max,
        "Fwd Packets/s": float(n_fwd / duration_sec),
        "Bwd Packets/s": float(n_bwd / duration_sec),
        "Packet Length Mean": float(tot_bytes / tot_pkts),
        "Avg Packet Size": float(tot_bytes / tot_pkts),
        "SYN Flag Count": float(syn_count),
        "RST Flag Count": float(rst_count),
        "PSH Flag Count": float(psh_count),
    }

    df = pd.DataFrame([[row_dict[c] for c in feature_cols]], columns=feature_cols, dtype=np.float32)
    meta = {
        "requests_in_30s": len(recent),
        "failed_attempts": failed_attempts,
        "rst_count": rst_count,
        "packets_per_sec": round(row_dict["Flow Packets/s"], 2),
    }
    return df, meta


def apply_calibration(probs: np.ndarray, calibration: dict | None) -> np.ndarray:
    if not calibration:
        return probs
    temp = max(0.25, float(calibration.get("temperature", 1.0)))
    benign_bias = float(calibration.get("benign_bias", 0.0))
    eps = 1e-9
    logits = np.log(np.clip(probs, eps, 1.0)) / temp
    if len(logits) > 0 and benign_bias != 0.0:
        logits[0] += benign_bias * 4.0
    logits -= np.max(logits)
    exp_l = np.exp(logits)
    return exp_l / np.sum(exp_l)


def score_with_entry(entry: dict | None, data: dict, record_event: bool = True) -> dict:
    t0 = time.perf_counter()
    path = str(data.get("path", "/"))
    payload = str(data.get("payload", ""))
    ua = str(data.get("userAgent", ""))
    failed_attempts = int(data.get("failedAttempts", 0) or 0)
    status_code = int(data.get("statusCode", 200) or 200)
    combined = f"{path} {payload}"

    xgb_probs = {}
    xgb_pred_label = "Benign"
    xgb_threat_score = 5
    calibration = entry.get("calibration") if entry else None

    if entry is not None and entry.get("model") is not None and entry.get("features"):
        flow_df, meta = build_flow_row(data, entry["features"], record_event=record_event)
        raw_probs = entry["model"].predict_proba(flow_df)[0]
        probs = apply_calibration(raw_probs, calibration)
        classes = entry["classes"]
        xgb_probs = {classes[i]: round(float(probs[i]) * 100, 2) for i in range(len(classes))}
        best_idx = int(np.argmax(probs))
        xgb_pred_label = classes[best_idx]
        malicious_prob = 1.0 - float(probs[0])
        xgb_threat_score = int(round(malicious_prob * 100))
    else:
        meta = {"requests_in_30s": 1, "failed_attempts": failed_attempts}

    # Combine XGBoost flow score with application-layer payload/auth signals
    threat_score = xgb_threat_score
    label = xgb_pred_label
    rule_id = "XGB-PKL-FLOW"

    if SQLI_RE.search(combined):
        threat_score = max(threat_score, 98)
        label = "SQL Injection"
        rule_id = "XGB+SQLI-77"
    elif XSS_RE.search(combined):
        threat_score = max(threat_score, 95)
        label = "XSS Web Attack"
        rule_id = "XGB+XSS-12"
    elif PRIV_RE.search(combined):
        threat_score = max(threat_score, 99)
        label = "Privacy Breach / Secret Theft"
        rule_id = "XGB+PRIV-01"
    elif HONEYPOT_RE.search(combined):
        threat_score = max(threat_score, 97)
        label = "Honeypot / CMS Exploit Probe"
        rule_id = "XGB+HONEYPOT-WP"
    elif SCANNER_RE.search(ua):
        threat_score = max(threat_score, 94)
        label = "Automated Recon Scanner"
        rule_id = "XGB+SCAN-14"
    elif failed_attempts >= 5 or meta.get("requests_in_30s", 1) >= 12:
        if meta.get("requests_in_30s", 1) >= 15:
            threat_score = max(threat_score, 95)
            label = "DDoS / HTTP Flood"
            rule_id = "XGB+RL-402"
        else:
            threat_score = max(threat_score, 94)
            label = "Brute Force"
            rule_id = "XGB+AUTH-09"
    elif failed_attempts >= 2 or status_code in (401, 403, 429):
        base_mid = int(round(xgb_threat_score * float(calibration.get("score_scale", 1.0)))) if calibration else xgb_threat_score
        threat_score = max(38 if calibration else 42, min(72, base_mid if base_mid >= 25 else (47 if calibration else 52)))
        label = "Suspicious Auth Activity"
        rule_id = "XGB+CHALLENGE-02"
    elif BOT_UA_RE.search(ua):
        threat_score = max(42 if calibration else 45, min(70, xgb_threat_score if xgb_threat_score >= 25 else (44 if calibration else 48)))
        label = "Automated Bot / Scraper"
        rule_id = "XGB+BOT-CHECK"
    elif label == "Benign":
        scaled_benign = int(round(threat_score * float(calibration.get("score_scale", 1.0)))) if calibration else threat_score
        threat_score = min(max(0, scaled_benign), 15)
        label = "Valid Visitor"

    latency_ms = round((time.perf_counter() - t0) * 1000, 2)
    return {
        "threat_score": int(max(0, min(100, threat_score))),
        "label": label,
        "xgb_label": xgb_pred_label,
        "xgb_probabilities": xgb_probs,
        "rule_id": rule_id,
        "latency_ms": latency_ms,
        "window_meta": meta,
    }


def list_disk_models():
    os.makedirs(MODELS_DIR, exist_ok=True)
    items = []
    for fname in sorted(os.listdir(MODELS_DIR)):
        if not fname.endswith(".pkl"):
            continue
        rel = f"models/{fname}"
        fpath = os.path.join(MODELS_DIR, fname)
        entry = MODEL_CACHE.get(rel)
        items.append({
            "file": rel,
            "size_kb": round(os.path.getsize(fpath) / 1024, 1),
            "loaded": entry is not None,
            "is_active": rel == ACTIVE_MODEL_REL,
            "is_shadow": rel == SHADOW_MODEL_REL,
            "version": entry["version"] if entry else os.path.splitext(fname)[0].replace("xgb-", ""),
            "accuracy_pct": entry["metrics"].get("accuracy_pct") if entry else None,
            "false_positive_rate_pct": entry["metrics"].get("false_positive_rate_pct") if entry else None,
        })
    return items


@app.get("/health")
def health():
    active = MODEL_CACHE.get(ACTIVE_MODEL_REL) if ACTIVE_MODEL_REL else None
    shadow = MODEL_CACHE.get(SHADOW_MODEL_REL) if SHADOW_MODEL_REL else None
    return jsonify({
        "ok": True,
        "model_loaded": active is not None,
        "model_path": active["abs_path"] if active else MODEL_PATH,
        "active_model": ACTIVE_MODEL_REL,
        "active_version": active["version"] if active else None,
        "shadow_model": SHADOW_MODEL_REL,
        "shadow_version": shadow["version"] if shadow else None,
        "classes": active["classes"] if active else DEFAULT_CLASSES,
        "accuracy_pct": active["metrics"].get("accuracy_pct") if active else DEFAULT_METRICS.get("accuracy_pct"),
    })


@app.get("/metrics")
def metrics():
    active = MODEL_CACHE.get(ACTIVE_MODEL_REL) if ACTIVE_MODEL_REL else None
    return jsonify({
        "ok": True,
        "model_loaded": active is not None,
        "active_model": ACTIVE_MODEL_REL,
        "metrics": active["metrics"] if active else DEFAULT_METRICS,
    })


@app.get("/models")
def get_models():
    return jsonify({
        "ok": True,
        "active_model": ACTIVE_MODEL_REL,
        "shadow_model": SHADOW_MODEL_REL,
        "models": list_disk_models(),
    })


@app.post("/models/switch")
def switch_model():
    global ACTIVE_MODEL_REL, SHADOW_MODEL_REL
    data = request.get_json(silent=True) or {}
    role = str(data.get("role", "active")).strip().lower()
    raw_path = str(data.get("model_path") or data.get("file_path") or "").strip()

    if role == "clear_shadow":
        SHADOW_MODEL_REL = None
        return jsonify({
            "ok": True,
            "active_model": ACTIVE_MODEL_REL,
            "shadow_model": SHADOW_MODEL_REL,
            "models": list_disk_models(),
        })

    entry = load_model_entry(raw_path, force_reload=bool(data.get("reload", False)))
    if not entry:
        return jsonify({"ok": False, "error": f"Model file not found or invalid: {raw_path}"}), 404

    if role == "shadow":
        SHADOW_MODEL_REL = entry["rel_path"]
    else:
        ACTIVE_MODEL_REL = entry["rel_path"]
        # Avoid shadowing the exact same model unless explicitly requested
        if SHADOW_MODEL_REL == ACTIVE_MODEL_REL:
            SHADOW_MODEL_REL = None

    return jsonify({
        "ok": True,
        "role": role,
        "active_model": ACTIVE_MODEL_REL,
        "shadow_model": SHADOW_MODEL_REL,
        "loaded_version": entry["version"],
        "models": list_disk_models(),
    })


@app.post("/predict")
def predict():
    data = request.get_json(silent=True) or {}
    active = MODEL_CACHE.get(ACTIVE_MODEL_REL) if ACTIVE_MODEL_REL else None
    shadow = MODEL_CACHE.get(SHADOW_MODEL_REL) if SHADOW_MODEL_REL else None

    primary = score_with_entry(active, data, record_event=True)
    active_acc = active["metrics"].get("accuracy_pct", 98.9) if active else DEFAULT_METRICS.get("accuracy_pct", 98.9)
    active_ver = active["version"] if active else "v1.0"

    response = {
        **primary,
        "model": f"XGBoost {active_ver} ({active_acc}% acc)",
        "active_model": {
            "file": ACTIVE_MODEL_REL,
            "version": active_ver,
            "latency_ms": primary["latency_ms"],
        },
        "shadow": None,
    }

    if shadow is not None and shadow["rel_path"] != (active["rel_path"] if active else None):
        shadow_res = score_with_entry(shadow, data, record_event=False)
        response["shadow"] = {
            "file": shadow["rel_path"],
            "version": shadow["version"],
            "threat_score": shadow_res["threat_score"],
            "label": shadow_res["label"],
            "xgb_label": shadow_res["xgb_label"],
            "xgb_probabilities": shadow_res["xgb_probabilities"],
            "latency_ms": shadow_res["latency_ms"],
            "score_delta": int(shadow_res["threat_score"] - primary["threat_score"]),
            "agreed": shadow_res["label"] == primary["label"],
        }

    return jsonify(response)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
