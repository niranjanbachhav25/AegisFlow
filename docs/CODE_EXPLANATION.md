# AegisFlow — Complete Code & Architecture Guide (Viva Reference)

AegisFlow is an automated Security Operations Center (SOC) that monitors a live website (`AeroTrail` travel app or Nginx logs), scores every incoming request using an **XGBoost (`model.pkl`)** machine learning model + rule checks, triggers **n8n automation**, stores blocked IPs and logs in **MySQL 8.0 (`aegisflow`)**, and displays real-time telemetry in a **React** SOC dashboard.

---

## 1. End-to-End Request Flow (सोप्या भाषेत Flow)

```text
User / Attacker
   │
   ▼
[1] AeroTrail Travel Website (backend/dummy_site/server.js, Port 3000)
    or Nginx Access Log Parser
   │  (logs IP, method, URL path, failed logins, honeypot /wp-admin probes)
   ▼
[2] Node.js SOC Backend (backend/api/server.js, Port 4000)
   ├── Checks MySQL whitelist_ips & blocked_ips (backend/api/db.js)
   ├── Parses logs & builds feature vector (backend/api/detector.js)
   ├── Calls Flask ML Service (backend/ml_service/app.py, Port 5000)
   │      └── Loads model.pkl (trained with XGBoost on CSE-CIC-IDS2018)
   ├── Applies 3-Tier Response:
   │      • Score < 20%   → ALLOWED (Normal User)
   │      • Score 20–80%  → CHALLENGE_CAPTCHA (Suspicious)
   │      • Score > 80%   → BLOCKED (Auto-saved in MySQL blocked_ips)
   └── Notifies n8n workflow (backend/n8n/aegisflow-workflow.json)
   │
   ▼
[3] React SOC Dashboard (frontend/, Port 5173)
    Polls /api/analytics every second and lets Admin manage blocked IPs.
```

---

## 2. Backend Files (`backend/`)

### `backend/api/db.js` — MySQL 8.0 Connection & Schema
- Connects to MySQL (`127.0.0.1:3306`, database `aegisflow`) using credentials from `backend/.env` (`DB_HOST`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`).
- Creates 8 tables automatically on startup: `blocked_ips`, `whitelist_ips`, `traffic_logs`, `incidents`, `audit_logs`, `settings`, `admins`, and `admin_sessions`.
- Seeds default SOC Admin (`username: admin`, `password: Admin@123`) hashed with Node's built-in `scrypt` + random 16-byte salt.

### `backend/api/mitreAttack.js` — MITRE ATT&CK Tagging & Heatmap Aggregator
- Maps every non-benign detection to an Enterprise ATT&CK Technique & Tactic (`T1190`, `T1110`, `T1595`, `T1595.003`, `T1552`, `T1083`, `T1059`, `T1505`, `T1071`, `T1498`, `T1499`).
- Provides `buildAttackMatrix()` for `GET /api/mitre/matrix`. Full details are documented in [`docs/MITRE_ATTACK_TAGGING.md`](./MITRE_ATTACK_TAGGING.md).

### `backend/api/detector.js` — Detection Helper & Nginx Log Parser
- `parseNginxLine(rawLine)`: Parses standard Nginx combined log lines into `ip`, `method`, `path`, `statusCode`, and `bytesSent`.
- `fallbackThreatScore(...)`: Fast pattern check for SQL injection, XSS, `/wp-admin` honeypot probes, brute-force logins, and DDoS bursts if Flask is offline.
- `analyzeRequest(...)`: Builds the 20 flow features, sends them to Flask `/predict` (`http://localhost:5000/predict`), and combines ML score + rule checks into the final `0–100` risk score and attack type.

### `backend/api/server.js` — Express REST API (Port 4000)
- Exposes all SOC APIs under `/api/*`:
  - `/api/health`, `/api/analytics`, `/api/ml-metrics`
  - `/api/visit` (live check from AeroTrail or simulator) and `/api/nginx/ingest`
  - `/api/blocked-ips`, `/api/whitelist`, `/api/incidents`, `/api/settings`
  - `/api/admin/login`, `/api/admin/me`, `/api/admin/logout`, `/api/admin/profile`
- Uses bearer tokens stored in `admin_sessions` (12-hour lifetime) to protect admin actions.

### `backend/dummy_site/server.js` & `backend/dummy_site/public/index.html` — AeroTrail Travel Site (Port 3000)
- A lightweight realistic travel website (`AeroTrail`) with Destinations, Flights, Hotels, Bookings, and User Login.
- Includes hidden honeypot endpoints like `/wp-admin`, `/wp-login.php`, `/xmlrpc.php` — legitimate travelers never open WordPress admin routes, so any request there immediately flags high risk and alerts AegisFlow (`POST /api/visit`).

### `backend/ml_service/train_xgboost.py` & `app.py` — Machine Learning Engine (Port 5000)
- `train_xgboost.py` (and `AegisFlow_XGBoost_Colab.ipynb` for Google Colab): Trains an `XGBClassifier` on CSE-CIC-IDS2018 Parquet datasets using 20 CICFlowMeter features and saves `model.pkl` + `model_metrics.json`.
- `app.py`: Lightweight Flask API with `/health`, `/metrics`, and `/predict` endpoints that loads `model.pkl` once at startup and returns attack classification + threat score.

### `backend/nginx/nginx.conf` & `backend/api/nginxWatcher.js` — Nginx Reverse Proxy & Log Watcher
- `nginx.conf`: Configures Nginx on port `8888` to proxy `AeroTrail` (`127.0.0.1:3000`) and write Combined access logs to `backend/nginx/logs/access.log`.
- `nginxWatcher.js` (`npm run nginx-watch`): Watches `access.log` in real time and forwards each new line to n8n webhook (`:5678`) or `/api/gateway/ingest-nginx` fallback.

### `backend/n8n/aegisflow-workflow.json`
- Ready-to-import n8n webhook automation workflow: receives Nginx logs, calls Flask `/predict` (`:5000`), switches on `<20 / 20–80 / >80`, and posts verdicts back to `/api/gateway/n8n-event`.

---

## 3. Frontend Files (`frontend/src/`)

### Core Layout & Shared Components
- `frontend/src/App.jsx`: Main application state, page router, 1-second `/api/analytics` polling, live threat toast banner, and admin session handling.
- `frontend/src/api/socApi.js`: Clean `fetch` wrapper for all backend `/api/*` endpoints with token attachment.
- `frontend/src/components/Topbar.jsx` & `Sidebar.jsx`: Navigation shell showing Target domain, ML engine status, MySQL connection badge, unread alert count, and signed-in admin.
- `frontend/src/components/Card3D.jsx`: Interactive 3D glassmorphic card panel with mouse-tracked tilt and cyan glow.
- `frontend/src/components/Background3D.jsx` & `Scene3DWidget.jsx`: Ambient 3D cyber particle grid and Three.js WebGL 3D widgets across subpages.
- `frontend/src/components/Globe3D.jsx`: Interactive Three.js 3D Threat Globe used on `DashboardPage` and `ThreatSourcesPage`.
- `frontend/src/components/ThreatCharts.jsx`: Timeline and Nginx volume bar/area charts (`Recharts`).
- `frontend/src/components/AdminLogin3D.jsx`: Admin login card with 3D vault widget for username/password authentication.
- `frontend/src/styles/theme.css`: Unified responsive 3D glassmorphic SOC stylesheet (`#0f3a44` / `#071e24` / `#22e6f5`).

### Dashboard Pages (`frontend/src/pages/`)
- `DashboardPage.jsx`: Main SOC Command Center with Threat Globe, live 4-card KPI grid, Firewall Feed, and ML Confidence bars.
- `WebsiteGatewayPage.jsx`: Interactive Traffic Simulator + Nginx Raw Log Parser showing 3-tier `ALLOWED` / `CHALLENGE_CAPTCHA` / `BLOCKED` verdicts.
- `ThreatsPage.jsx` & `ThreatSourcesPage.jsx`: Incident triage filter (`High`, `Medium`, `Low`) and attacker origin IP intelligence.
- `MitreAttackPage.jsx`: Interactive MITRE ATT&CK Matrix, tactic coverage heatmap, technique detail intelligence card, and tagged detections feed.
- `FirewallPage.jsx`: Edge WAF rules table and 3-tier auto-remediation status.
- `MLDetectionPage.jsx`: XGBoost `model.pkl` accuracy, per-class F1 scores, and auto-block threshold slider.
- `TrafficPage.jsx`: Nginx HTTP endpoint RPS and latency breakdown.
- `ReportsPage.jsx`: Searchable audit log table with JSON export.
- `AutomationPage.jsx`: n8n SOAR pipeline stages and interactive playbook toggles.
- `AdminPage.jsx`: Protected Admin Console to block IPs manually, manage whitelists, edit profile/password, and export DB logs.
- `SettingsPage.jsx`: Configures target domain, suspicious/high-risk thresholds (`20%` / `80%`), Flask URL, and auto-block toggle.

---

## 4. How to Start Everything Locally

Run each service in a separate terminal from `NAeigsFlow/backend`:

1. **MySQL 8.0**: Ensure `MySQL80` service is running on port `3306` (credentials in `backend/.env`).
2. **Backend SOC API (Port 4000):** `cd backend && npm start`
3. **Flask XGBoost ML Service (Port 5000):** `cd backend && npm run ml`
4. **AeroTrail Travel Website (Port 3000):** `cd backend && node dummy_site/server.js`
5. **React Dashboard (Port 5173):** `cd frontend && npm run dev`
