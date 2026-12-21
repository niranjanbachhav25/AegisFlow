# AegisFlow — Updated Software Requirements Specification (SRS)
**Automated Threat Intelligence & Auto-Remediation System (Custom Mini-SOAR)**  
**Institution:** S.M.D.R. Government Polytechnic, Dhule (Third Year Diploma in Computer Engineering, MSBTE K-Scheme, 2026–2027)  
**Group No:** 9 | **Guide:** Mr. S. P. Arutwar Sir  
**Team:** Niranjan Bachhav (347, Leader) • Darshan Ahire (352) • Nishant Desale (310) • Laxman Khairnar (323)

---

## 1. System Architecture & Technology Stack
1. **Frontend (3D SOC Platform — `frontend/`):** React 18 + Vite + Three.js (`lucide-react`) featuring an interactive 3D Threat Globe, per-module 3D WebGL visualizations, 3D tiltable telemetry cards, and 12 modular pages (including MITRE ATT&CK Matrix).
2. **Backend Gateway & Persistence (`backend/api/`):** Node.js REST API (`backend/api/server.js`, port `4000`) + **MySQL 8.0 (`mysql2/promise`, database `aegisflow`)** (legacy SQLite artifact `backend/api/aegisflow.db` retained only for reference).
3. **ML Inference Service (`backend/ml_service/`):** Python Flask API (`backend/ml_service/app.py`, port `5000`) loading user-supplied `backend/ml_service/model.pkl` (XGBoost / Random Forest trained on CICIDS2017 / CSE-CIC-IDS2018), with automatic fallback scoring in Node.js if Flask is temporarily unavailable.
4. **Orchestration & Log Ingestion (`backend/n8n/`):** Nginx Combined `access.log` ingestion (`POST /api/gateway/ingest-nginx`) and importable `n8n` workflow (`backend/n8n/aegisflow-workflow.json`).

---

## 2. Updated Functional Requirements
| ID | Requirement | Priority |
|---|---|---|
| **FR-01** | Capture & ingest Nginx `access.log` entries (`POST /api/gateway/ingest-nginx`) and live visitor requests (`POST /api/gateway/visit`). | MUST |
| **FR-02** | Parse raw Nginx Combined log strings (`IP`, `timestamp`, `method`, `path`, `statusCode`, `userAgent`) into structured JSON. | MUST |
| **FR-03** | Send extracted features to the Flask ML API (`model.pkl`) with automatic heuristic fallback to compute a numeric Threat Score (`0–100`). | MUST |
| **FR-04** | Apply **3-Tier Graduated Response** using admin-configured thresholds: Safe (`< 20`) → `ALLOWED`; Suspicious (`20–80`) → `CHALLENGE_CAPTCHA`; High Risk (`> 80`) → `HACKER_BLOCKED`. | MUST |
| **FR-05** | Automatically block high-risk attacker IPs in SQLite `blocked_ips` (respecting `whitelist_ips`) and reject repeat visits (`IP_ALREADY_BLOCKED`). | MUST |
| **FR-06** | Generate real-time SecOps alerts in `security_alerts` (in-app live alert banner & notification modal, plus optional Slack/Discord webhook dispatch). | SHOULD |
| **FR-07** | Display 3D real-time threat metrics, remediation feeds, website logs, and traffic telemetry across all dashboard modules. | SHOULD |
| **FR-08** | Enforce **Admin Authentication** (`admins` + `admin_sessions` with salted `scrypt` hashing and 12h Bearer tokens) before opening the Admin Panel, displaying the signed-in Admin Name & Role. | MUST |
| **FR-09** | Allow authenticated Admins to manually block, unblock (`UNBLOCKED`), re-block, or delete IPs, manage `whitelist_ips`, and download full SQLite DB backups (`/api/admin/backup`). | MUST |
| **FR-10** | Maintain an immutable `admin_audit_logs` trail of every login, manual override, whitelist edit, settings change, and automated block. | SHOULD |
| **FR-11** | Map every non-benign detection to standardized **MITRE ATT&CK** techniques & tactics (`T1190`, `T1110`, `T1595`, `T1552`, `T1498`, etc.), persist `attack_technique` & `tactic` in `website_logs` and `blocked_ips`, and visualize tactic coverage in an interactive heatmap matrix (`/api/mitre/matrix`). | SHOULD |

---

## 3. Database Schema (MySQL 8.0 — `aegisflow`)
```mermaid
erDiagram
    admins ||--o{ admin_sessions : "authenticates"
    website_logs }o--o| blocked_ips : "triggers_auto_block"
    website_logs }o--o{ security_alerts : "raises"
    admins ||--o{ admin_audit_logs : "audited_in"

    website_logs {
        int id PK
        text ip
        text host
        text path
        text method
        text user_agent
        text payload
        int ml_score
        text threat_type
        varchar attack_technique
        varchar tactic
        text verdict
        text created_at
    }
    blocked_ips {
        int id PK
        text ip UK
        text host
        text path
        text attack_type
        int confidence
        text rule_id
        text source
        text status
        varchar attack_technique
        varchar tactic
        text notes
        text blocked_at
    }
    whitelist_ips {
        int id PK
        text ip UK
        text label
        text added_by
        text created_at
    }
    security_alerts {
        int id PK
        text ip
        text host
        text path
        text severity
        text title
        text message
        int acknowledged
        text created_at
    }
    admins {
        int id PK
        text username UK
        text name
        text role
        text password_hash
        text created_at
    }
    admin_sessions {
        text token PK
        int admin_id FK
        text expires_at
        text created_at
    }
    admin_audit_logs {
        int id PK
        text actor
        text action
        text target
        text details
        text created_at
    }
    system_settings {
        text key PK
        text value
    }
```

---

## 4. Implemented UI Pages (12 Modules in `frontend/src/pages/`)
1. **SOC Overview** (`frontend/src/pages/DashboardPage.jsx`)
2. **Website Gateway & Logs** (`frontend/src/pages/WebsiteGatewayPage.jsx`)
3. **Threats & Incidents** (`frontend/src/pages/ThreatsPage.jsx`)
4. **MITRE ATT&CK Matrix** (`frontend/src/pages/MitreAttackPage.jsx` — tactic coverage heatmap; details in [MITRE_ATTACK_TAGGING.md](./MITRE_ATTACK_TAGGING.md))
5. **Firewall & Rules** (`frontend/src/pages/FirewallPage.jsx`)
6. **ML Detection** (`frontend/src/pages/MLDetectionPage.jsx`)
7. **Threat Sources** (`frontend/src/pages/ThreatSourcesPage.jsx`)
8. **Nginx Traffic** (`frontend/src/pages/TrafficPage.jsx`)
9. **Reports & Logs** (`frontend/src/pages/ReportsPage.jsx`)
10. **n8n Playbooks** (`frontend/src/pages/AutomationPage.jsx`)
11. **Admin Panel & DB** (`frontend/src/pages/AdminPage.jsx` + `frontend/src/components/AdminLogin3D.jsx`)
12. **Protection Settings** (`frontend/src/pages/SettingsPage.jsx`)
