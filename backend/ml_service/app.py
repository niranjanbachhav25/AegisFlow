"""
AegisFlow Flask ML Inference Service
Drop your trained scikit-learn / XGBoost .pkl file at: ml_service/model.pkl
Run: python app.py
"""
import os
import pickle
from flask import Flask, jsonify, request

app = Flask(__name__)
MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.pkl")

loaded_model = None
if os.path.exists(MODEL_PATH):
    with open(MODEL_PATH, "rb") as f:
        loaded_model = pickle.load(f)


def extract_features(data: dict):
    path = str(data.get("path", "/"))
    payload = str(data.get("payload", ""))
    ua = str(data.get("userAgent", ""))
    method = str(data.get("method", "GET")).upper()
    failed = int(data.get("failedAttempts", 0) or 0)
    status_code = int(data.get("statusCode", 200) or 200)

    combined = f"{path} {payload}"
    special_chars = sum(1 for c in combined if c in "'\"<>;&|$`\\")
    return [
        len(path),
        len(payload),
        special_chars,
        1 if method == "POST" else 0,
        failed,
        status_code,
        1 if any(k in ua.lower() for k in ("sqlmap", "nikto", "nmap", "hydra", "python", "curl")) else 0,
    ]


@app.get("/health")
def health():
    return jsonify({
        "ok": True,
        "model_loaded": loaded_model is not None,
        "model_path": MODEL_PATH,
    })


@app.post("/predict")
def predict():
    data = request.get_json(silent=True) or {}
    features = extract_features(data)

    if loaded_model is not None:
        try:
            # Supports classifiers with predict_proba or direct predict
            if hasattr(loaded_model, "predict_proba"):
                proba = loaded_model.predict_proba([features])[0]
                threat_score = int(round(float(max(proba[1:]) if len(proba) > 1 else proba[0]) * 100))
            else:
                pred = loaded_model.predict([features])[0]
                threat_score = 92 if int(pred) == 1 else 8

            label = "Malicious Traffic" if threat_score > 80 else ("Suspicious Traffic" if threat_score >= 20 else "Valid Visitor")
            return jsonify({
                "threat_score": threat_score,
                "label": label,
                "rule_id": "FLASK-PKL-01",
                "model": "Flask XGBoost/RF (.pkl)",
            })
        except Exception as exc:
            return jsonify({"error": f"Model inference failed: {exc}"}), 500

    # Safe fallback if user hasn't placed model.pkl yet
    score = min(99, features[2] * 14 + features[4] * 15 + features[6] * 45)
    label = "Malicious Traffic" if score > 80 else ("Suspicious Traffic" if score >= 20 else "Valid Visitor")
    return jsonify({
        "threat_score": score,
        "label": label,
        "rule_id": "FLASK-FALLBACK-01",
        "model": "Flask Heuristic (no model.pkl found)",
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
