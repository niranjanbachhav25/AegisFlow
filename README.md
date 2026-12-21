
# AegisFlow — Automated Threat Intelligence & Auto-Remediation System

## Folder Structure
- `frontend/` — 3D React + Vite + Three.js SOC Web Application
- `backend/`
  - `backend/api/` — Node.js REST API + SQLite Threat Database (`aegisflow.db`)
  - `backend/ml_service/` — Python Flask ML API (drop your trained model at `backend/ml_service/model.pkl`)
  - `backend/n8n/` — Importable n8n workflow (`aegisflow-workflow.json`)
- `docs/` — Updated Software Requirements Specification (`UPDATED_SRS_SPEC.md`)

## Running Locally
1. **Start Backend API & SQLite Database** (port `4000`):
   ```bash
   cd backend
   npm start
   ```
2. **Start Frontend 3D SOC** (port `5173`):
   ```bash
   cd frontend
   npm run dev
   ```
3. *(Optional)* **Start Python Flask ML Model Service** (port `5000`):
   ```bash
   cd backend/ml_service
   pip install -r requirements.txt
   python app.py
   ```
**To run All Project On local Machine just paste The Following Commands:******                                                                                                    
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd backend; npm start"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd backend; npm run ml"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd backend; npm run dummy"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd backend; npm run n8n"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd backend; npm run nginx-watch"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd frontend; npm run dev"
cd backend; npm run nginx-start

**TO Stop all The services Paste This Lines**                                                                                                                                             
 npm run nginx-stop 2>$null
3000,4000,5000,5173,5678,5679,8888 | ForEach-Object {
  Get-NetTCPConnection -LocalPort $_ -State Listen -ErrorAction SilentlyContinue |
    Select-Object -ExpandProperty OwningProcess -Unique |
    ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue }
}
Get-CimInstance Win32_Process -Filter "Name = 'node.exe'" |
  Where-Object { $_.CommandLine -match 'nginxWatcher\.js' } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
