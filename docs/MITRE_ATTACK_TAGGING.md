# MITRE ATT&CK Tagging & Coverage Heatmap — AegisFlow Documentation

This guide explains how **MITRE ATT&CK Tagging** works in AegisFlow — from backend detection mapping and MySQL database schema changes to the new **ATT&CK Matrix** page and tactic coverage heatmap. It is written to be practical for developers and easy to explain during reviews or vivas.

---

## 1. What Is MITRE ATT&CK (and Why Add It)?

**MITRE ATT&CK** is a globally recognized knowledge base of real-world cyberattack behaviors maintained by MITRE. Instead of only labeling logs with custom strings like `"Honeypot Probe"` or `"SQLI-01"`, ATT&CK organizes attacks into two standard levels:

1. **Tactics** (*Why* the attacker is acting) — e.g., `TA0043 Reconnaissance`, `TA0001 Initial Access`, `TA0006 Credential Access`, `TA0040 Impact`.
2. **Techniques** (*How* the attacker executes it) — e.g., `T1190 Exploit Public-Facing Application`, `T1110 Brute Force`, `T1595 Active Scanning`.

### Benefits in AegisFlow
- **Standardized SOC Language:** Every alert and blocked IP maps to the same industry taxonomy used by enterprise SIEM/SOAR tools (Splunk, Elastic, Sentinel).
- **Visibility into Attack Coverage:** The **Tactic Coverage Heatmap** shows at a glance which attacker behaviors have been observed, which are most frequent, and which remain unseen.
- **Actionable Remediation:** Selecting any technique displays detection signals, mapped AegisFlow rules, affected routes/IPs, and concrete mitigation guidance.
- **Better Forensics & Reporting:** Both `website_logs` and `blocked_ips` store `attack_technique` and `tactic` directly in MySQL, and the full matrix can be exported as JSON.

---

## 2. End-to-End Architecture & Data Flow

```mermaid
flowchart LR
    A["Incoming Request / Nginx Log"] --> B["detector.js\n(Flask XGBoost / Rule Fallback)"]
    B --> C["mitreAttack.js\nmapDetectionToAttack()"]
    C --> D["server.js\n3-Tier Decision Engine"]
    D -->|"ALLOWED (<20%)"| E["website_logs\n(attack_technique = NULL)"]
    D -->|"CHALLENGE (20-80%)\nor BLOCKED (>80%)"| F["website_logs & blocked_ips\n(attack_technique, tactic)"]
    F --> G["GET /api/mitre/matrix\nbuildAttackMatrix()"]
    G --> H["MitreAttackPage.jsx\nHeatmap + Enterprise Matrix"]
```

### Files Added or Updated
| Layer | File | Purpose |
|---|---|---|
| Backend Mapping | `backend/api/mitreAttack.js` | Official tactic/technique catalog, `mapDetectionToAttack()`, `getHeatLevel()`, and `buildAttackMatrix()` aggregator. |
| Database Schema | `backend/api/db.js` | Adds `attack_technique` and `tactic` columns to `website_logs` and `blocked_ips`, safely migrates existing tables, seeds tags, and backfills older untagged rows. |
| Detection Pipeline | `backend/api/detector.js` | Enriches both Flask XGBoost and rule-fallback detection results with ATT&CK metadata. |
| REST API | `backend/api/server.js` | Saves tags on every visit, auto-block, n8n event, and manual block; exposes `GET /api/mitre/matrix`. |
| Frontend API Client | `frontend/src/api/socApi.js` | Adds `socApi.getMitreMatrix()`. |
| Frontend Matrix Page | `frontend/src/pages/MitreAttackPage.jsx` | Interactive ATT&CK Matrix, tactic coverage heatmap, technique detail intelligence card, filters, JSON export, and recent tagged logs table. |
| UI Integration | `App.jsx`, `Sidebar.jsx`, `socData.js`, `WebsiteGatewayPage.jsx`, `AdminPage.jsx`, `theme.css` | Adds sidebar navigation (`ATT&CK Matrix`) and compact ATT&CK badges in Live Monitor, Admin Blocklist, and Inspection Modal. |

---

## 3. Complete Technique Mapping Table

AegisFlow tracks **8 Enterprise Tactics** and **11 Techniques** relevant to web application, API, credential, and denial-of-service telemetry.

> **Important:** Legitimate requests (`Valid Visitor` / `ALLOWED`) are intentionally stored with `attack_technique = NULL` and `tactic = NULL` so coverage metrics reflect **actual detections only**.

| Technique ID | Technique Name | Tactic (ID) | Typical AegisFlow Triggers | Mapped Rules | Default Severity |
|---|---|---|---|---|---|
| **T1595** | Active Scanning | Reconnaissance (`TA0043`) | `nmap`, `nikto`, `sqlmap`, `masscan` User-Agents, Port Scan | `SCAN-01`, `XGB+SCAN-14` | Medium |
| **T1595.003** | Wordlist Scanning | Reconnaissance (`TA0043`) | `/wp-admin`, `/wp-login`, `/phpmyadmin`, `/xmlrpc.php`, honeypot probes | `TRAP-WP-01`, `XGB+HONEYPOT-WP` | High |
| **T1190** | Exploit Public-Facing Application | Initial Access (`TA0001`) | SQL Injection (`OR 1=1`, `UNION SELECT`, `'--`), XSS (`<script>`, `onerror=`) | `SQLI-01`, `XSS-01`, `SQLI-ML-77`, `XGB+SQLI-77`, `XGB+XSS-12` | Critical |
| **T1059** | Command and Scripting Interpreter | Execution (`TA0002`) | OS command injection patterns (`; ls`, `; whoami`, `$(...)`) | `CMD-01`, `XGB+CMD-01` | Critical |
| **T1505** | Server Software Component | Persistence (`TA0003`) | Web shell probes (`/shell.php`, `/cmd.php`, `/webshell`) | `SHELL-01`, `TRAP-SHELL-01` | Critical |
| **T1110** | Brute Force | Credential Access (`TA0006`) | Repeated HTTP 401/403 login failures, credential stuffing bursts | `AUTH-BRUTE`, `WAF-AUTH-09`, `XGB+AUTH-09`, `CHALLENGE-01`, `XGB+CHALLENGE-02` | High |
| **T1552** | Unsecured Credentials | Credential Access (`TA0006`) | Secret file probes (`/.env`, `/.git`, `wp-config`, `/etc/passwd`, `/secrets`) | `PRIV-01`, `XGB+PRIV-01` | Critical |
| **T1083** | File and Directory Discovery | Discovery (`TA0007`) | Path traversal (`../`), backup downloads (`db.sql`, `backup.zip`) | `DISC-01`, `PRIV-01` | Medium |
| **T1071** | Application Layer Protocol | Command and Control (`TA0011`) | Automated HTTP clients (`curl`, `wget`, `python-requests`, headless browsers) | `BOT-CHECK`, `XGB+BOT-CHECK` | Medium |
| **T1498** | Network Denial of Service | Impact (`TA0040`) | Volumetric DDoS / DoS flow bursts classified by XGBoost | `RL-SYN-402` | Critical |
| **T1499** | Endpoint Denial of Service | Impact (`TA0040`) | Rapid endpoint floods (`≥15` requests from one IP in 30s) | `XGB+RL-402` | High |

### Mapping Precedence Rules
In `mapDetectionToAttack()`, checks run from **most specific to most general** to prevent mislabeling combined attacks:
1. Benign / `ALLOWED` short-circuit → `null`
2. Webshell (`T1505`) & Command Injection (`T1059`)
3. SQLi / XSS / Web Attack (`T1190`)
4. Secret files (`T1552`) & Directory discovery (`T1083`)
5. Honeypot / Wordlist / CMS scans (`T1595.003`)
6. Endpoint HTTP flood (`T1499`) & Network DDoS (`T1498`)
7. Brute Force & suspicious login activity (`T1110`)
8. Active scanners (`T1595`)
9. Automated bots / scrapers (`T1071`)
10. Manual admin blocks default to `T1190`; any other non-benign anomaly defaults to `T1595`.

---

## 4. Database Schema Changes (MySQL 8.0)

Two nullable columns were added to **both** `website_logs` and `blocked_ips`:

```sql
ALTER TABLE website_logs
  ADD COLUMN attack_technique VARCHAR(32) DEFAULT NULL,
  ADD COLUMN tactic VARCHAR(64) DEFAULT NULL;

ALTER TABLE blocked_ips
  ADD COLUMN attack_technique VARCHAR(32) DEFAULT NULL,
  ADD COLUMN tactic VARCHAR(64) DEFAULT NULL;
```

### Automatic Migration & Backfill
You **do not** need to drop your database or run SQL manually:
- On startup, `initDb()` in `backend/api/db.js` queries `INFORMATION_SCHEMA.COLUMNS` and adds any missing column safely (idempotent).
- Any existing rows in `blocked_ips` or non-`ALLOWED` rows in `website_logs` that have `attack_technique IS NULL` are automatically classified and backfilled using `mapDetectionToAttack()`.
- Full DB backups (`GET /api/admin/backup`) automatically include both new columns.

### Seeded Examples
- `185.220.101.45` (`/api/login`, Brute Force) → `T1110` • `Credential Access`
- `91.132.147.202` (`/api/bookings`, DDoS) → `T1498` • `Impact`
- `45.146.164.110` (`/wp-admin`, Honeypot Probe) → `T1595.003` • `Reconnaissance`
- `103.75.201.18` (`/.env`, Secret File Probe) → `T1552` • `Credential Access`
- `website_logs` SQLi probe (`admin' OR 1=1 --`) → `T1190` • `Initial Access`

---

## 5. API Reference

### `GET /api/mitre/matrix`
Returns the enriched ATT&CK Matrix built from the latest 500 `website_logs` rows and all `blocked_ips` rows.

**Sample Response:**
```json
{
  "ok": true,
  "generatedAt": "2026-12-21T08:45:00.000Z",
  "summary": {
    "totalTaggedLogs": 12,
    "totalTaggedBlocks": 4,
    "totalTaggedEvents": 16,
    "coveredTechniques": 5,
    "totalTechniques": 11,
    "coveragePct": 45,
    "coveredTactics": 4,
    "totalTactics": 8,
    "topTechnique": { "id": "T1190", "name": "Exploit Public-Facing Application", "totalHits": 6 },
    "topTactic": { "id": "TA0001", "name": "Initial Access", "totalHits": 6 }
  },
  "tactics": [
    {
      "id": "TA0043",
      "name": "Reconnaissance",
      "shortName": "Recon",
      "techniqueCount": 2,
      "coveredCount": 1,
      "coveragePct": 50,
      "logHits": 2,
      "blockedCount": 1,
      "totalHits": 3,
      "heatLevel": 2,
      "techniques": []
    }
  ],
  "techniques": [],
  "recentTagged": []
}
```

### Enriched Existing Endpoints
- **`POST /api/gateway/visit`** → response includes `attackTechnique`, `techniqueName`, `tactic`.
- **`POST /api/gateway/ingest-nginx`** → each parsed item includes `attackTechnique`, `tactic`.
- **`POST /api/gateway/n8n-event`** → accepts optional `attackTechnique` & `tactic` (otherwise auto-maps) and returns them.
- **`GET /api/blocked-ips`** & **`POST /api/blocked-ips`** → items include `attackTechnique`, `techniqueName`, `tactic`.
- **`GET /api/gateway/logs`** → log rows include `attack_technique` and `tactic`.

---

## 6. Frontend: ATT&CK Matrix Page & Heatmap Scale

Open **ATT&CK Matrix** (`MAP` badge) in the left sidebar (`frontend/src/pages/MitreAttackPage.jsx`).

### Key UI Sections
1. **KPI Summary Cards:** Technique Coverage (`X / 11`), Active Tactics (`X / 8`), Tagged Detections (`website_logs`), Tagged Blocked IPs (`blocked_ips`).
2. **Tactic Coverage Heatmap Strip:** Displays all 8 Enterprise Tactics with coverage percentage, hit count, and heat color. Clicking any tactic filters the matrix and recent events table.
3. **Interactive Enterprise Matrix Grid:** Columns = Tactics, Cells = Techniques. Filter by **All**, **Observed Only**, or **Unseen Only**, or search via the top bar.
4. **Technique Intelligence Panel:** Clicking any cell shows its description, official `attack.mitre.org` link, severity, detection signals, mapped AegisFlow rule IDs, observed source IPs, targeted paths, and mitigation advice.
5. **Recent ATT&CK-Tagged Detections Table:** Live table of tagged logs; clicking a row jumps to that technique in the Intelligence Panel.
6. **JSON Export:** Click **Export Matrix JSON** to download a full snapshot for reports or audits.

### Heatmap Intensity Scale (`getHeatLevel`)
| Level | Hit Count | Visual Color | Meaning |
|---|---|---|---|
| **0** | `0` | Dim Slate | Unseen (no detections yet) |
| **1** | `1–2` | Cool Cyan | Low observed activity |
| **2** | `3–5` | Teal | Moderate observed activity |
| **3** | `6–12` | Amber | High observed activity |
| **4** | `13+` | Red | Critical concentration of hits |

### ATT&CK Tags Across Other Pages
- **Live Website Monitor (`WebsiteGatewayPage.jsx`):** Shows an `ATT&CK` badge inside the blocked alert card and a dedicated `ATT&CK` column in the live access log table.
- **Admin Console (`AdminPage.jsx`):** Shows an `ATT&CK` column inside the MySQL Blocked IPs Registry.
- **Inspection Modal (`App.jsx`):** Clicking any blocked IP displays its `MITRE ATT&CK` ID, technique name, and tactic badge.

---

## 7. How to Test & Demo the Feature

1. **Start Backend & Frontend:**
   - Backend: `cd backend && npm start` (auto-migrates MySQL schema and backfills existing rows)
   - Frontend: `cd frontend && npm run dev`
2. **Trigger Sample Detections** from **Live Website Monitor** (`POST /api/gateway/visit`):
   - **Valid User** (`/home`, normal UA) → `ALLOWED`, no ATT&CK tag
   - **SQL Injection** (`/login`, `admin' OR 1=1 --`) → tagged **`T1190`** (`Initial Access`)
   - **Honeypot Probe** (`/wp-admin`) → tagged **`T1595.003`** (`Reconnaissance`)
   - **Secret File Probe** (`/.env`) → tagged **`T1552`** (`Credential Access`)
   - **Brute Force** (5+ failed logins) → tagged **`T1110`** (`Credential Access`)
   - **Scanner UA** (`sqlmap/1.7` or `nmap`) → tagged **`T1595`** (`Reconnaissance`)
3. **Check the ATT&CK Matrix Page:** Click **Refresh** — the heatmap tiles, hit counters, coverage %, sample IPs, and recent tagged logs table update immediately from MySQL.

---

## 8. Quick Viva / Review Q&A

- **Q: Does AegisFlow tag normal valid users?**  
  **A:** No. Only suspicious (`CHALLENGE_CAPTCHA`), blocked (`HACKER_BLOCKED` / `IP_ALREADY_BLOCKED`), and firewall-blocked records receive ATT&CK tags so coverage metrics stay honest.
- **Q: How are existing MySQL databases updated without losing data?**  
  **A:** `initDb()` inspects `INFORMATION_SCHEMA.COLUMNS` before issuing `ALTER TABLE`, then backfills previously untagged rows automatically.
- **Q: What happens if the backend API is temporarily offline when opening the ATT&CK Matrix page?**  
  **A:** The page shows an `OFFLINE PREVIEW` indicator and renders a fallback matrix computed from the active in-memory blocklist feed so the UI never breaks.
- **Q: How do you add a new ATT&CK technique later?**  
  **A:** Add the technique object to `ATTACK_TECHNIQUES` and a matching condition inside `mapDetectionToAttack()` in `backend/api/mitreAttack.js` (and mirror it in `FALLBACK_TECHNIQUES` in `MitreAttackPage.jsx` for offline preview).
