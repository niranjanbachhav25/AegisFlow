# Model Versioning & A/B Testing (Shadow Mode) — AegisFlow Documentation

This guide explains how **Model Versioning & Shadow Mode A/B Testing** works in AegisFlow — storing multiple `model.pkl` files, running a candidate model silently beside the active production model, tracking **accuracy, live latency, and false positive rate (FPR)**, and promoting versions with zero downtime.

---

## 1. What Is Model Versioning & Shadow Mode?

When updating a security ML model (like an XGBoost intrusion detector), blindly replacing `model.pkl` in production is risky: a new model might be slower, miss attacks, or generate excessive false-positive IP bans.

**AegisFlow solves this with two capabilities:**

1. **Model Version Registry (`ml_models` + `backend/ml_service/models/*.pkl`):** Store multiple versioned `.pkl` bundles (`v1.0`, `v1.1-shadow`, `v2.0`, etc.) with metadata, evaluation metrics, live latency averages, and promotion status (`ACTIVE`, `SHADOW`, `ARCHIVED`).
2. **Shadow Mode A/B Testing (`ml_shadow_comparisons`):**
   - The **Active** model decides the real production verdict (`ALLOWED`, `CHALLENGE_CAPTCHA`, `HACKER_BLOCKED`).
   - The **Shadow** model silently scores the **same live request** in parallel and logs its score, label, latency, and delta — **without ever blocking real users**.
   - Once you verify the candidate's accuracy, latency, and false positive rate look good, click **Activate** to promote it instantaneously (hot-reloaded in Flask, no restart required).

---

## 2. End-to-End Architecture & Shadow Inference Flow

```mermaid
flowchart LR
    A["Incoming Request\n(AeroTrail / NovaShop / Nginx)"] --> B["Node API (server.js)\nanalyzeRequest()"]
    B --> C["Flask ML Service (:5000)\nPOST /predict"]
    C --> D["Active Model\nmodels/xgb-v1.0.pkl"]
    C -.->|"Silent Shadow Copy\n(never blocks traffic)"| E["Shadow Model\nmodels/xgb-v1.1-shadow.pkl"]
    D -->|"Production Verdict\n+ latency_ms"| F["recordModelTelemetry()\nMySQL ml_models"]
    E -->|"Shadow Score, Label,\nDelta, Agreed"| G["MySQL\nml_shadow_comparisons"]
    F --> H["MLDetectionPage.jsx\nRegistry + A/B Comparison UI"]
    G --> H
    H -->|"POST /api/ml/models/:id/activate"| I["Flask POST /models/switch\nZero-Downtime Hot Reload"]
```

---

## 3. Files Added or Updated

| Layer | File | Purpose |
|---|---|---|
| Flask ML Service | `backend/ml_service/app.py` | Bootstraps `backend/ml_service/models/`, caches loaded `.pkl` bundles in memory, exposes `GET /models` and `POST /models/switch`, and runs Active + Shadow inference on `POST /predict`. |
| Model Directory | `backend/ml_service/models/` | Holds versioned `.pkl` bundles (`xgb-v1.0.pkl` baseline, `xgb-v1.1-shadow.pkl` calibrated candidate, plus any newly trained `xgb-v*.pkl`). |
| Training Script | `backend/ml_service/train_xgboost.py` | Adds `--version <tag>` CLI argument (e.g., `python train_xgboost.py --version v2.0`) and computes `false_positive_rate_pct` automatically from the confusion matrix. |
| Database Schema | `backend/api/db.js` | Creates `ml_models` and `ml_shadow_comparisons`, calculates baseline FPR from `model_metrics.json`, and seeds `v1.0` (`active`) and `v1.1-shadow` (`shadow`). |
| Detection Client | `backend/api/detector.js` | Passes through `latencyMs`, `activeModel`, and `shadow` from Flask `/predict`. |
| REST API | `backend/api/server.js` | Adds `/api/ml/models`, `/api/ml/models/:id/activate`, `/api/ml/models/:id/shadow`, `/api/ml/models/compare`, `/api/ml/shadow-logs`, rolling latency updates, and Flask sync helper. |
| Frontend API Client | `frontend/src/api/socApi.js` | Adds `listMlModels`, `registerMlModel`, `activateMlModel`, `toggleShadowMlModel`, `deleteMlModel`, `runShadowCompare`, and `getShadowLogs`. |
| Frontend UI | `frontend/src/pages/MLDetectionPage.jsx` | Adds Model Version Registry table, **Activate** / **Shadow** / **Delete** controls, Shadow A/B comparison bars, live test presets, comparison history table, and Register Version modal. |

---

## 4. Database Schema (MySQL 8.0)

### 4.1 `ml_models`
Stores every registered model version and its static + live rolling metrics.

```sql
CREATE TABLE IF NOT EXISTS ml_models (
  id INT AUTO_INCREMENT PRIMARY KEY,
  version VARCHAR(64) UNIQUE NOT NULL,
  name VARCHAR(150) NOT NULL,
  algorithm VARCHAR(120) NOT NULL DEFAULT 'XGBoost',
  file_path VARCHAR(255) NOT NULL,
  dataset VARCHAR(150) DEFAULT 'CSE-CIC-IDS2018 (Parquet)',
  status VARCHAR(32) NOT NULL DEFAULT 'archived',   -- 'active' | 'shadow' | 'archived'
  is_active TINYINT NOT NULL DEFAULT 0,
  is_shadow TINYINT NOT NULL DEFAULT 0,
  accuracy_pct DOUBLE DEFAULT 0,
  precision_pct DOUBLE DEFAULT 0,
  recall_pct DOUBLE DEFAULT 0,
  f1_pct DOUBLE DEFAULT 0,
  false_positive_rate_pct DOUBLE DEFAULT 0,
  avg_latency_ms DOUBLE DEFAULT 0,
  predictions_count INT NOT NULL DEFAULT 0,
  training_seconds DOUBLE DEFAULT 0,
  notes TEXT,
  created_at VARCHAR(64) NOT NULL,
  activated_at VARCHAR(64) DEFAULT NULL
) ENGINE=InnoDB;
```

### 4.2 `ml_shadow_comparisons`
Stores each side-by-side live comparison between the Active and Shadow models.

```sql
CREATE TABLE IF NOT EXISTS ml_shadow_comparisons (
  id INT AUTO_INCREMENT PRIMARY KEY,
  site_id INT DEFAULT NULL,
  ip VARCHAR(64) NOT NULL,
  path VARCHAR(255) NOT NULL,
  active_model_id INT NOT NULL,
  active_version VARCHAR(64) NOT NULL,
  active_score INT NOT NULL,
  active_label VARCHAR(120) NOT NULL,
  active_latency_ms DOUBLE DEFAULT 0,
  shadow_model_id INT NOT NULL,
  shadow_version VARCHAR(64) NOT NULL,
  shadow_score INT NOT NULL,
  shadow_label VARCHAR(120) NOT NULL,
  shadow_latency_ms DOUBLE DEFAULT 0,
  score_delta INT NOT NULL DEFAULT 0,
  agreed TINYINT NOT NULL DEFAULT 1,
  ground_truth_verdict VARCHAR(48) DEFAULT NULL,
  created_at VARCHAR(64) NOT NULL
) ENGINE=InnoDB;
```

### Seeded Default Versions
| Version | File Path | Status | Notes |
|---|---|---|---|
| **`v1.0`** | `models/xgb-v1.0.pkl` | `ACTIVE` | Exact copy of `backend/ml_service/model.pkl` (98.93% acc, 98.99% F1, **1.36% FPR** from confusion matrix). |
| **`v1.1-shadow`** | `models/xgb-v1.1-shadow.pkl` | `SHADOW` | Calibrated candidate (`temperature=0.85`, `benign_bias=+0.03`, `score_scale=0.96`) using the trained XGBoost estimator so shadow A/B testing yields real probability/score deltas right away. |

> You can replace `v1.1-shadow` or register any brand new trained `.pkl` bundle (e.g., `v2.0`) at any time.

---

## 5. How the Key Metrics Are Calculated

| Metric | Source | Formula / Meaning |
|---|---|---|
| **Accuracy (%)** | Evaluation dataset (`model_metrics.json`) | `(Correct Predictions / Total Test Samples) × 100` (`98.93%` for `v1.0`). |
| **False Positive Rate (%)** | Confusion matrix benign row | `FP / (FP + TN) × 100`. For `v1.0`, Benign row is `[11245, 13, 93, 49]` → `(13 + 93 + 49) / 11400 = 1.36%`. Lower means fewer valid users falsely challenged/blocked. |
| **Avg Latency (ms)** | Live rolling average per prediction | Flask measures inference wall-clock time via `time.perf_counter()` and Node updates the rolling mean: `((prevAvg × prevCount) + newLatency) / (prevCount + 1)`. |
| **Score Delta (`Δ`)** | Live shadow comparison | `shadow_score - active_score`. Negative means the shadow model considers the request safer than Active. |
| **Agreement Rate (%)** | Live shadow comparisons | `(Matching Labels / Total Comparisons) × 100`. |

---

## 6. API Reference

### 6.1 Node Backend API (`http://localhost:4000`)

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/ml/models` | Lists all registered models (`ml_models`), `activeModel`, `shadowModel`, `flaskOnline`, `comparisonSummary`, and last 30 `recentComparisons`. |
| `POST` | `/api/ml/models` | Registers a new `.pkl` model version (`version`, `name`, `filePath`, `algorithm`, `accuracyPct`, `f1Pct`, `falsePositiveRatePct`, `notes`). |
| `POST` / `PATCH` | `/api/ml/models/:id/activate` | Promotes model `:id` to **Active Production**, archives the previous active model, syncs Flask (`POST /models/switch`), and logs `MODEL_ACTIVATE` in `admin_audit_logs`. |
| `POST` / `PATCH` | `/api/ml/models/:id/shadow` | Toggles model `:id` as the **Shadow A/B Candidate** (or disables shadow mode if already active as shadow) and syncs Flask. |
| `POST` | `/api/ml/models/compare` | Runs an instant live A/B test request against both Active and Shadow models and writes the comparison to `ml_shadow_comparisons`. |
| `DELETE` | `/api/ml/models/:id` | Removes an archived or shadow model registration (active model cannot be deleted). |
| `GET` | `/api/ml/shadow-logs` | Returns recent comparison history (supports `?disagreementsOnly=1`). |

**Sample `GET /api/ml/models` Response (truncated):**
```json
{
  "ok": true,
  "flaskOnline": true,
  "activeModel": { "id": 1, "version": "v1.0", "status": "active", "accuracyPct": 98.93, "falsePositiveRatePct": 1.36, "avgLatencyMs": 2.41, "predictionsCount": 14 },
  "shadowModel": { "id": 2, "version": "v1.1-shadow", "status": "shadow", "accuracyPct": 98.93, "falsePositiveRatePct": 1.02, "avgLatencyMs": 1.85, "predictionsCount": 14 },
  "comparisonSummary": {
    "totalComparisons": 14,
    "agreedCount": 13,
    "disagreements": 1,
    "agreementRatePct": 92.9,
    "avgScoreDelta": 3.2
  },
  "models": [],
  "recentComparisons": []
}
```

### 6.2 Python Flask ML Service (`http://localhost:5000`)

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/models` | Lists `.pkl` files discovered in `backend/ml_service/models/`, file sizes, and active/shadow flags. |
| `POST` | `/models/switch` | Accepts `{ "role": "active" | "shadow" | "clear_shadow", "model_path": "models/xgb-v2.0.pkl" }` and hot-reloads in memory. |
| `POST` | `/predict` | Runs Active + Shadow scoring and returns standard verdict fields plus `active_model` and `shadow` objects. |

---

## 7. How to Add & Roll Out a New `model.pkl` Version

1. **Train with a version tag** (when `Datasets/` is available) or export from Colab:
   ```bash
   python backend/ml_service/train_xgboost.py --version v2.0
   ```
   This saves `backend/ml_service/models/xgb-v2.0.pkl` automatically (alongside `model.pkl`).
2. **Or drop any trained `.pkl` manually** into `backend/ml_service/models/xgb-v2.0.pkl`.
3. **Register it in AegisFlow:**
   - Open **ML Engine** (`XGB` badge) in the sidebar → click **Register Version**.
   - Fill in `v2.0`, file path `models/xgb-v2.0.pkl`, and evaluation metrics (`Accuracy`, `F1-Score`, `FPR`).
4. **Evaluate safely in Shadow Mode:**
   - Click **Shadow** on `v2.0`. Real traffic continues to use `v1.0` while `v2.0` logs live comparisons.
5. **Promote when ready:**
   - Click **Activate** on `v2.0` — Flask swaps models in memory immediately with zero downtime.
6. **Instant Rollback:**
   - If `v2.0` shows higher FPR or latency, click **Activate** on `v1.0` to roll back in one click.

---

## 8. Frontend Guide (`MLDetectionPage.jsx`)

Open **ML Engine** (`XGB` badge) in the sidebar:
- **Header Pills:** Shows currently **Active** and **Shadow** versions, plus **Refresh** and **Register Version**.
- **Model Version Registry Table:** Displays every version's file path/size, status badge (`ACTIVE` / `SHADOW` / `ARCHIVED`), **Accuracy**, **Avg Latency**, **False Positive Rate**, **F1-Score**, **Predictions**, and one-click **Activate / Shadow / Delete** buttons.
- **Shadow Mode A/B Comparison Panel:**
  - Live test buttons: **Test Benign**, **Test Suspicious**, **Test Bot UA**.
  - KPI tiles: Comparisons, Agreement %, Diverged count, Avg `|Δ Score|`.
  - Side-by-side comparison bars for **Accuracy**, **False Positive Rate**, and **Avg Live Latency**.
- **Recent Shadow Predictions Log:** Shows Active vs Shadow score, label, latency, delta (`Δ`), and `AGREE`/`DIFF` chip with an **All / Showing Diverged** filter toggle.
- **Existing Views Preserved:** 3D XGBoost Feature Lattice, Auto-Block Threshold slider, Active KPI cards, and Per-Class Evaluation table.

---

## 9. Quick Viva / Review Q&A

- **Q: Does the Shadow model ever block a real visitor?**  
  **A:** No. Only the Active model's score and label drive the 3-tier decision (`ALLOWED` / `CHALLENGE_CAPTCHA` / `HACKER_BLOCKED`). The Shadow model only logs telemetry to `ml_shadow_comparisons`.
- **Q: Do I need to restart Flask or Node when activating a different model version?**  
  **A:** No. Calling `POST /api/ml/models/:id/activate` updates MySQL and calls Flask's `POST /models/switch` to swap the in-memory estimator instantly.
- **Q: How do you quickly roll back a bad model?**  
  **A:** Click **Activate** on the previous version (e.g., `v1.0`) — all previous `.pkl` files stay preserved in `backend/ml_service/models/`.
- **Q: How is False Positive Rate calculated for `v1.0`?**  
  **A:** From the benign row of `confusion_matrix` in `model_metrics.json`: `(13 + 93 + 49) / 11400 = 1.36%`.
