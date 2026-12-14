# AegisFlow — Nginx & n8n Live Integration Guide (Windows)

Complete real-time pipeline:

```text
Browser / Attacker
   ▼ http://localhost:8888
Nginx Reverse Proxy (backend/nginx/nginx.conf)
   ├── proxies traffic to AeroTrail (http://127.0.0.1:3000)
   └── writes logs to backend/nginx/logs/access.log
          ▼
Log Watcher (cd backend && npm run nginx-watch)
          ▼ POST http://localhost:5678/webhook/aegisflow-nginx-ingest
n8n Workflow (backend/n8n/aegisflow-workflow.json)
   ├── Parse Nginx Log to JSON
   ├── POST http://localhost:5000/predict  (XGBoost model.pkl)
   ├── Switch (< 20 Allow | 20–80 Challenge | > 80 Block)
   └── POST http://localhost:4000/api/gateway/n8n-event
          ▼
MySQL 8.0 (aegisflow) + React SOC Dashboard (http://localhost:5173)
```

---

## Step 1: Start Core AegisFlow Services
Open separate terminals from `NAeigsFlow`:
1. **MySQL API (`:4000`):** `cd backend && npm start`
2. **XGBoost Flask ML (`:5000`):** `cd backend && npm run ml`
3. **AeroTrail Site (`:3000`):** `cd backend && npm run dummy`
4. **React SOC (`:5173`):** `cd frontend && npm run dev`

---

## Step 2: Start n8n & Import the AegisFlow Workflow
Since Node.js is installed, you can run n8n directly without Docker:

```powershell
npx n8n
```

1. Open http://localhost:5678 in your browser and finish quick local account setup.
2. Click **Add workflow -> Import from File** and select:
   `backend/n8n/aegisflow-workflow.json`
3. Switch the workflow toggle at the top-right to **Active** (important so the production `/webhook/aegisflow-nginx-ingest` URL listens!).

---

## Step 3: Start the Nginx Log Watcher
In a new terminal inside `NAeigsFlow/backend`:

```powershell
npm run nginx-watch
```

- It automatically creates and watches `backend/nginx/logs/access.log`.
- Every new line is forwarded to **n8n (`:5678`)** first, or directly to `http://localhost:4000/api/gateway/ingest-nginx` if n8n is turned off.

---

## Step 4: Start Your Local Nginx (`C:\nginx-1.30.6`)
Nginx is already installed at `C:\nginx-1.30.6\nginx.exe`. Start it from `NAeigsFlow/backend`:

```powershell
npm run nginx-start
```

*(To stop Nginx cleanly: `npm run nginx-stop`)*

Now open http://localhost:8888 instead of `:3000` — every click and attack on AeroTrail goes through **Nginx (`:8888`) → `access.log` → `nginx-watch` → `n8n` → `XGBoost` → `MySQL` → `React SOC`**!

---

## Quick Test (Without Installing Nginx First)
If you want to verify `nginx-watch` + `n8n` + `XGBoost` + `MySQL` right away, run in PowerShell while `npm run nginx-watch` is open:

```powershell
Add-Content backend/nginx/logs/access.log '185.220.101.99 - - [14/Dec/2026:19:00:00 +0530] "GET /wp-admin HTTP/1.1" 403 180 "-" "sqlmap/1.7"'
```

You will immediately see the IP `185.220.101.99` scored > 80%, blocked in MySQL `blocked_ips`, and displayed live on `http://localhost:5173`!
