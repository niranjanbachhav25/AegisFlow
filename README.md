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
