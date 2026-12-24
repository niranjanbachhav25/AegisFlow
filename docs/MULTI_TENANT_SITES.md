# Multi-Tenant / Site Support — AegisFlow Documentation

This guide explains how **Multi-Tenant / Site Support** works in AegisFlow — from the MySQL database schema and automatic migration to tenant-aware REST APIs, ingestion keys, the Topbar **Site Switcher**, and per-site SOC dashboards. It is written to be practical for developers and easy to explain during project reviews or vivas.

---

## 1. What Is Multi-Tenant / Site Support (and Why Add It)?

Originally, AegisFlow tracked a single `target_domain` with one shared pool of logs, blocked IPs, whitelists, alerts, and detection thresholds. In real-world deployments, organizations operate **multiple web properties** — for example:

- **`aerotrail-travel.com`** (`production`) — public customer travel storefront & booking portal (local demo app: `http://localhost:3000`, `npm run dummy`)
- **`novashop-demo.com`** (`staging`) — demo e-commerce storefront & checkout portal (local demo app: `http://localhost:3001`, `npm run novashop`)
- **`staging.aerotrail.com`** (`staging`) — pre-release test environment

**Multi-Tenant / Site Support** lets **one AegisFlow instance** protect all of them simultaneously while keeping each domain's data and security policy completely isolated:

- **Isolated Logs & Alerts:** Traffic and security alerts for `novashop-demo.com` never mix into `aerotrail-travel.com`.
- **Isolated Blocklists & Whitelists:** An IP blocked on `aerotrail-travel.com` does not blindly lock out `novashop-demo.com` (and vice versa). The same applies to trusted whitelists.
- **Isolated Per-Site Settings:** Each site can have its own `suspicious_threshold` (CAPTCHA), `high_risk_threshold` (auto-block), `auto_block_enabled` toggle, `slack_webhook_url`, `flask_ml_url`, and disabled firewall rule list.
- **Site Switcher + Aggregate View:** Operators can switch between **All Sites (Aggregate)** and any individual site directly from the Topbar, and every dashboard updates live.
- **Per-Site Ingestion API Keys:** Every site gets a unique `api_key` (`af_site_...`) sent via the `X-Site-Key` header for secure, unambiguous log ingestion.

---

## 2. End-to-End Architecture & Request Routing Flow

```mermaid
flowchart LR
    A["Incoming Request / Log\n(AeroTrail, Nginx, n8n, cURL)"] --> B["resolveSiteForIngest()\n1. X-Site-Key header\n2. siteId\n3. host domain match\n4. Primary site fallback"]
    B --> C["getSettings(siteId)\nsite_settings -> system_settings"]
    C --> D["Per-Site Firewall Check\nblocked_ips (site_id, ip)\nwhitelist_ips (site_id, ip)"]
    D --> E["detector.js\nFlask XGBoost (.pkl) / Rules"]
    E --> F["3-Tier Decision\n(site's own thresholds)"]
    F --> G["Isolated MySQL Rows\nwebsite_logs, blocked_ips,\nsecurity_alerts, admin_audit_logs\n(tagged with site_id)"]
    G --> H["Topbar Site Switcher\nGET /api/*?siteId=<id|all>"]
    H --> I["Per-Site SOC Dashboards\n& Aggregate Overview"]
```

### Site Resolution Priority on Ingestion
When telemetry arrives at `/api/gateway/visit`, `/api/gateway/ingest-nginx`, `/api/gateway/n8n-event`, or `POST /api/blocked-ips`, AegisFlow resolves the target site in this order:
1. **`X-Site-Key` header** (or `siteKey` / `apiKey` in request body) — strongest match, unique per tenant.
2. **`siteId`** in request body or **`X-Site-Id` header**.
3. **`host`** domain matching `sites.domain` (case-insensitive, protocol/port stripped via `normalizeDomain()`).
4. **Primary site fallback** (`aerotrail-travel.com`, or the oldest registered site) — ensures legacy integrations work with zero breaking changes.

---

## 3. Files Added or Updated

| Layer | File | Purpose |
|---|---|---|
| Database Schema | `backend/api/db.js` | Adds `sites` and `site_settings` tables; adds `site_id` + indexes to `blocked_ips`, `whitelist_ips`, `website_logs`, `security_alerts`, and `admin_audit_logs`; upgrades unique keys to `(site_id, ip)`; seeds default sites & backfills legacy rows safely. |
| REST API | `backend/api/server.js` | Adds `GET/POST/PATCH/DELETE /api/sites` and `POST /api/sites/:id/rotate-key`; adds `?siteId=` scoping and per-site policy evaluation across analytics, logs, alerts, MITRE matrix, firewall rules, blocklist, whitelist, settings, backup, reset, and AI chat. |
| AI Assistant | `backend/api/socChat.js` | Scopes live MySQL assistant queries (`blocked_ips`, `website_logs`, `security_alerts`, `whitelist_ips`) to the active site when selected. |
| Nginx Watcher | `backend/api/nginxWatcher.js` | Supports `AEGISFLOW_SITE_HOST` and `AEGISFLOW_SITE_KEY` env vars so separate watcher processes can feed separate domains. |
| Frontend API Client | `frontend/src/api/socApi.js` | Persists `aegis_active_site_id` in `localStorage`, appends `?siteId=` via helper `withSite()`, and exposes site CRUD methods. |
| Topbar Switcher | `frontend/src/components/SiteSwitcher.jsx` | Interactive dropdown in Topbar to toggle between `All Sites` aggregate view and individual domain dashboards, displaying environment badges and live counts. |
| Sites Management Page | `frontend/src/pages/SitesPage.jsx` | Dedicated multi-tenant console with overview KPIs, tenant cards, Add/Edit/Pause/Delete site flows, API key reveal/copy/rotate, and ready-to-copy `cURL` & `nginxWatcher.js` snippets. |
| App State & Layout | `App.jsx`, `Topbar.jsx`, `Sidebar.jsx`, `socData.js`, `theme.css` | Holds global `sites` & `activeSiteId` state, re-fetches live telemetry on site switch, adds `Sites` (`MULTI`) nav entry, and styles switcher/cards/badges. |
| Per-Site Dashboards | `DashboardPage.jsx`, `WebsiteGatewayPage.jsx`, `ThreatsPage.jsx`, `MitreAttackPage.jsx`, `FirewallPage.jsx`, `ReportsPage.jsx`, `AutomationPage.jsx`, `AdminPage.jsx`, `SettingsPage.jsx`, `SocChatbot.jsx` | All pages reflect the selected site scope (or aggregate `All Sites` view) and scope edits, resets, backups, rule toggles, and tests accordingly. |

---

## 4. Database Schema Changes (MySQL 8.0)

### 4.1 New Table: `sites`
Stores every monitored web property (tenant).

```sql
CREATE TABLE IF NOT EXISTS sites (
  id INT AUTO_INCREMENT PRIMARY KEY,
  domain VARCHAR(255) UNIQUE NOT NULL,
  name VARCHAR(150) NOT NULL,
  environment VARCHAR(32) NOT NULL DEFAULT 'production',
  description VARCHAR(255) DEFAULT '',
  api_key VARCHAR(64) UNIQUE NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'active',
  created_at VARCHAR(64) NOT NULL
) ENGINE=InnoDB;
```

### 4.2 New Table: `site_settings`
Stores isolated policy overrides per site. If a key is absent for a site, AegisFlow falls back to global defaults in `system_settings`.

```sql
CREATE TABLE IF NOT EXISTS site_settings (
  site_id INT NOT NULL,
  setting_key VARCHAR(100) NOT NULL,
  setting_value TEXT NOT NULL,
  PRIMARY KEY (site_id, setting_key),
  CONSTRAINT fk_site_settings_site FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE
) ENGINE=InnoDB;
```

| `setting_key` | Default (`aerotrail-travel.com`) | Default (`novashop-demo.com`) | Meaning |
|---|---|---|---|
| `suspicious_threshold` | `20` | `15` | Score at or above this triggers CAPTCHA challenge. |
| `high_risk_threshold` | `80` | `70` | Score above this blocks the request and auto-bans IP. |
| `flask_ml_url` | `http://localhost:5000/predict` | `http://localhost:5000/predict` | ML scoring endpoint override. |
| `slack_webhook_url` | `""` | `""` | Optional Slack/Discord alert webhook per tenant. |
| `auto_block_enabled` | `1` | `1` | Enable/disable automatic IP blocking for this site. |
| `disabled_rules` | `[]` | `[]` | JSON array of firewall rule IDs disabled on this site. |

> Note: `novashop-demo.com` intentionally starts with stricter thresholds (`15 / 70`) than `aerotrail-travel.com` (`20 / 80`) so you can immediately demonstrate isolated per-site security policies.

### 4.3 Updated Existing Tables
A nullable `site_id INT DEFAULT NULL` column and indexes are added to:
- `blocked_ips` — **unique index upgraded** from `UNIQUE(ip)` → `UNIQUE(site_id, ip)` (`uniq_blocked_site_ip`)
- `whitelist_ips` — **unique index upgraded** from `UNIQUE(ip)` → `UNIQUE(site_id, ip)` (`uniq_whitelist_site_ip`)
- `website_logs` — indexed with `idx_logs_site_id`
- `security_alerts` — indexed with `idx_alerts_site_id`
- `admin_audit_logs` — indexed with `idx_audit_site_id`

### 4.4 Safe Automatic Migration & Backfill
You **do not** need to drop your database or run manual SQL:
- On backend startup, `initDb()` in `backend/api/db.js` creates `sites` and `site_settings` if missing.
- It inspects `INFORMATION_SCHEMA.COLUMNS` and `INFORMATION_SCHEMA.STATISTICS` before running any `ALTER TABLE` (fully idempotent).
- If `sites` is empty, it seeds `aerotrail-travel.com` (`production`) and `novashop-demo.com` (`staging`) with unique `af_site_...` API keys.
- Any previously recorded distinct `host` value in logs/blocks/alerts gets a matching `sites` row automatically.
- Existing legacy rows with `site_id IS NULL` are backfilled by matching `LOWER(host) = LOWER(sites.domain)`, falling back to the primary site ID.
- Finally, single-column `UNIQUE(ip)` constraints on `blocked_ips` and `whitelist_ips` are replaced with composite `UNIQUE(site_id, ip)`.

---

## 5. API Reference

### 5.1 Site Management Endpoints

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/api/sites` | Public (masks key if logged out) | Lists all sites with live isolated counts (`blockedCount`, `totalLogs`, `allowedLogs`, `suspiciousLogs`, `blockedLogs`, `requestsPerMin`, `unreadAlerts`, `whitelistCount`) and threshold settings. |
| `POST` | `/api/sites` | Admin Bearer Token | Creates a new tenant site (`domain`, `name`, `environment`, `description`, optional `suspiciousThreshold`, `highRiskThreshold`, `autoBlockEnabled`, `slackWebhookUrl`), generates a unique `api_key`, and initializes `site_settings`. |
| `PATCH` | `/api/sites/:id` | Admin Bearer Token | Updates `domain`, `name`, `environment`, `description`, or `status` (`active` / `paused`). |
| `DELETE` | `/api/sites/:id` | Admin Bearer Token | Deletes a site and all its isolated logs, blocks, alerts, whitelists, audit logs, and `site_settings`. Blocks deletion of the last remaining site. |
| `POST` | `/api/sites/:id/rotate-key` | Admin Bearer Token | Regenerates a fresh `af_site_...` ingestion API key for the site. |

**Sample `POST /api/sites` Request:**
```json
{
  "domain": "shop.aerotrail.com",
  "name": "AeroTrail Checkout",
  "environment": "production",
  "description": "Payment and checkout microservice",
  "suspiciousThreshold": 18,
  "highRiskThreshold": 75,
  "autoBlockEnabled": true
}
```

### 5.2 Tenant-Scoped Existing Endpoints
Pass **`?siteId=<id>`** (or `?siteId=all` / omit for aggregate view) — or send the **`X-Site-Id`** header:

- `GET /api/health?siteId=<id>` — scoped counters + `totalSites`
- `GET /api/analytics/live?siteId=<id>` — scoped KPIs, charts, top endpoints, firewall rules, playbooks, `activeSite`
- `GET /api/mitre/matrix?siteId=<id>` — scoped MITRE ATT&CK matrix & tactic heatmap
- `GET /api/settings?siteId=<id>` & `PATCH /api/settings?siteId=<id>` — per-site policy overrides (`site_settings`) or global defaults (`system_settings`)
- `POST /api/firewall/rules/:ruleId/toggle?siteId=<id>` — enable/disable a WAF rule for one site only
- `GET /api/gateway/logs?siteId=<id>` — scoped access logs, alerts, and counts
- `POST /api/gateway/alerts/ack?siteId=<id>` — acknowledge alerts for the selected site only
- `GET /api/blocked-ips?siteId=<id>` & `POST /api/blocked-ips` — scoped blocklist CRUD (unique per `(site_id, ip)`)
- `GET /api/whitelist?siteId=<id>` & `POST /api/whitelist` — scoped whitelist CRUD (unique per `(site_id, ip)`)
- `GET /api/audit-logs?siteId=<id>` — scoped admin & auto-block audit trail
- `GET /api/admin/backup?siteId=<id>` — includes `sites` & `site_settings`; scopes table export when `siteId` is specified
- `POST /api/admin/reset-logs?siteId=<id>` — resets logs, blocks, and alerts for **only** the selected site (or all sites if `all`)
- `POST /api/soc-chat` — accepts `{ message, siteId }` and scopes live DB answers to that tenant

### 5.3 Tenant-Aware Ingestion Endpoints
- `POST /api/gateway/visit` — resolves site via `X-Site-Key` / `siteId` / `host`
- `POST /api/gateway/ingest-nginx` — accepts `{ logText, siteId, host, siteKey }` or `X-Site-Key` header
- `POST /api/gateway/n8n-event` — accepts `{ ..., siteId, host, siteKey }` or `X-Site-Key` header

---

## 6. Onboarding Additional Web Properties

### Option A: Direct HTTP Telemetry (`cURL` / App Middleware)
```bash
curl -X POST http://localhost:4000/api/gateway/visit \
  -H "Content-Type: application/json" \
  -H "X-Site-Key: af_site_YOUR_SITE_KEY" \
  -d '{
    "ip": "198.51.100.42",
    "host": "novashop-demo.com",
    "path": "/api/login",
    "method": "POST",
    "userAgent": "python-requests/2.31",
    "payload": "admin'\'' OR 1=1 --"
  }'
```

### Option B: Multiple Nginx Virtual Hosts + Dedicated Watchers
Run one `nginxWatcher.js` process per site log file using environment variables:

```bash
# Terminal 1 — Public storefront
AEGISFLOW_SITE_HOST=aerotrail-travel.com \
AEGISFLOW_SITE_KEY=af_site_KEY_FOR_AEROTRAIL \
NGINX_LOG_PATH=C:/nginx/logs/aerotrail.access.log \
node backend/api/nginxWatcher.js

# Terminal 2 — Second demo storefront
AEGISFLOW_SITE_HOST=novashop-demo.com \
AEGISFLOW_SITE_KEY=af_site_KEY_FOR_NOVASHOP \
NGINX_LOG_PATH=C:/nginx/logs/novashop.access.log \
node backend/api/nginxWatcher.js
```

On Windows PowerShell:
```powershell
$env:AEGISFLOW_SITE_HOST = "novashop-demo.com"
$env:AEGISFLOW_SITE_KEY  = "af_site_KEY_FOR_NOVASHOP"
$env:NGINX_LOG_PATH      = "C:\nginx\logs\novashop.access.log"
node backend/api/nginxWatcher.js
```

### Option C: n8n Workflow Routing
In `backend/n8n/aegisflow-workflow.json`, forward `host` (and optionally `siteKey` / `siteId`) from the incoming webhook payload into `POST http://127.0.0.1:4000/api/gateway/n8n-event`. AegisFlow will automatically resolve the tenant and apply that site's thresholds and blocklist.

---

## 7. Frontend Guide

### 7.1 Topbar Site Switcher
Located in the Topbar (replacing the old static domain pill):
- Shows **`Site: All Sites (N)`** in aggregate mode, or **`Site: <domain> [ENV]`** when isolated.
- Dropdown displays every registered site with its environment badge (`PROD`, `INT`, `STG`, `DEV`), friendly name, live log count, and blocked IP count.
- Selection is persisted in `localStorage` under `aegis_active_site_id` so refreshing the browser keeps you on the same tenant dashboard.
- Footer shortcut **Manage Sites & Isolation Settings** jumps directly to the **Sites** page.

### 7.2 Sites & Multi-Tenant Page (`Sites` • `MULTI` badge)
Accessible from the left sidebar:
- **Overview KPIs:** Total Properties, Active Sites, Isolated Blocked IPs, Total Telemetry Logs.
- **Per-Site Cards:** Isolated metrics (`Logs`, `Blocked`, `Alerts`, `Whitelist`), current thresholds, auto-block status, **Open Dashboard**, **Settings**, and **API Key & Snippets**.
- **Admin Actions** (when logged in to Admin Console):
  - **Add Site** — register new domains with custom initial thresholds.
  - **Edit** — rename domain/name, change environment or description.
  - **Pause / Resume** — mark a site paused without deleting its history.
  - **Delete** — remove a site and all isolated child records.
  - **Rotate API Key** — regenerate `af_site_...` keys inside the Ingestion Setup modal.

### 7.3 Per-Site Isolation Across Existing Pages
- **SOC Command Center (`DashboardPage`):** Title, KPIs, 3D Globe arcs, timeline charts, ML tiles, and remediation feed update immediately when switching sites.
- **Live Website Monitor (`WebsiteGatewayPage`):** Shows logs/alerts for the selected site. When viewing `All Sites`, includes a **Target Tenant Site** selector to choose which property receives simulated requests or Nginx log batches.
- **Defense Settings (`SettingsPage`):** Clearly labels whether you are editing **Global Defaults** (`All Sites`) or **Isolated Site Policy** (`site_settings` for a specific domain).
- **Admin Console (`AdminPage`):** Blocklist, Whitelist, Audit Ledger, Manual Block target selector, Backup JSON, and Clear Logs (`0`) all respect the active site scope so clearing test logs on one site leaves other sites untouched.
- **MITRE ATT&CK Matrix, Incidents, Firewall, Forensics, SOAR Flows & AI Assistant:** All query and display data scoped to the selected site.

---

## 8. How to Test & Demo Isolation

1. **Start Backend & Frontend:**
   - Backend: `cd backend && npm start` (auto-creates `sites` + `site_settings`, seeds `aerotrail-travel.com` & `novashop-demo.com`, migrates `(site_id, ip)` unique keys, and backfills existing rows)
   - Frontend: `cd frontend && npm run dev`
2. **Verify Default Sites:**
   - Open the Topbar **Site Switcher** — you should see **All Sites (2)**, **`aerotrail-travel.com` (`PROD`)**, and **`novashop-demo.com` (`STG`)**.
3. **Demonstrate Isolated Attack & Blocklist:**
   - Switch to **`novashop-demo.com`** in the Topbar.
   - Open **Live Monitor**, trigger an **SQL Injection (`>80`)** from IP `198.51.100.77`.
   - Confirm `198.51.100.77` is blocked and logged under **`novashop-demo.com`**.
   - Switch to **`aerotrail-travel.com`** — notice `novashop-demo.com`'s log and block **do not** appear here, and `198.51.100.77` can still be evaluated independently against `aerotrail-travel.com`'s own thresholds (`20% / 80%`)!
4. **Demonstrate Per-Site Settings:**
   - Open **Settings** while on **`novashop-demo.com`** — defaults are `15% / 70%`.
   - Switch Topbar to **`aerotrail-travel.com`** — defaults are `20% / 80%`.
   - Change a threshold on one site and save — the other site's policy stays unchanged.
5. **Demonstrate Adding a New Site:**
   - Unlock **Admin Console** (`admin` / `Admin@123`).
   - Open **Sites** → **Add Site** → add `shop.aerotrail.com` (`staging`).
   - Click its **Key** button to view/copy the generated `af_site_...` key and `cURL` / `nginxWatcher.js` commands.

---

## 9. Quick Viva / Review Q&A

- **Q: Can the same IP be blocked on one site and allowed on another?**  
  **A:** Yes. The unique constraint on both `blocked_ips` and `whitelist_ips` was upgraded from `UNIQUE(ip)` to `UNIQUE(site_id, ip)`, so blocks and whitelists are strictly isolated per domain.
- **Q: What happens if an existing database already has logs before this update?**  
  **A:** `initDb()` safely migrates the tables using `INFORMATION_SCHEMA` checks, creates site entries for existing hosts, and backfills `site_id` automatically without losing any rows.
- **Q: Are API keys exposed to unauthenticated users?**  
  **A:** No. `GET /api/sites` masks keys (`af_site_••••xxxx`) unless the caller provides a valid Admin Bearer token.
- **Q: Do old clients like `dummy_site/server.js` or `nginxWatcher.js` break?**  
  **A:** No. They remain 100% compatible because AegisFlow resolves `host` to its matching site and falls back to the primary site (`aerotrail-travel.com`) when no `X-Site-Key` or `siteId` is supplied.
- **Q: Can I view combined SOC metrics across every domain?**  
  **A:** Yes. Select **All Sites (Aggregate)** in the Topbar Site Switcher (or omit `?siteId=` in API calls) to aggregate KPIs, charts, logs, and alerts across every tenant.
