# ERI — Zero-to-Run Guide (Windows Laptop Setup & Verification)

This guide assumes you have just opened your Windows laptop and need to launch **ERI (Evidence-Based Risk Intelligence)** reliably for an academic evaluation or controlled live demonstration.

---

## Step 1: Open the Project in VS Code

1. Open **Visual Studio Code**.
2. Click **File → Open Folder...** and select:
   ```text
   c:\Users\DARSHAN TARWARE\3rd_Year\5th_Sem\06_Project\05_ERI_Project\00_ERI_Project
   ```
3. Open a PowerShell terminal in VS Code (`Ctrl + ~` or **Terminal → New Terminal**).
4. Verify you are in the repository root:
   ```powershell
   pwd
   Get-ChildItem
   ```
   You should see `backend\`, `frontend\`, `docs\`, `.env.example`, `start_eri.ps1`, and `README.md`.

---

## Step 2: Check Prerequisites

| Tool | Required Version | Verification Command |
| :--- | :--- | :--- |
| **Python** | `3.11+` (verified on `3.14.0`) | `python --version` |
| **Node.js** | `18+` (verified on `v24.18.0`) | `node --version` |
| **npm** | `9+` (verified on `11.16.0`) | `npm --version` |
| **Backend Packages** | `fastapi>=0.115.0`, `uvicorn[standard]>=0.30.0`, `sqlalchemy>=2.0.35`, `pydantic>=2.9.0`, `python-multipart>=0.0.12`, `httpx>=0.27.0`, `pytest>=8.3.0` | `backend\.venv\Scripts\pip.exe list` |
| **Frontend Packages** | `react ^18.3.1`, `react-router-dom ^6.28.0`, `@tanstack/react-query ^5.60.0`, `@xyflow/react ^12.3.5`, `recharts ^2.13.3`, `lucide-react ^0.460.0`, `typescript ^5.6.3`, `vite ^5.4.11` | `npm --prefix frontend list --depth=0` |
| **Database** | Built-in SQLite (`backend/eri.db`) — no external DB server required | Created automatically on startup |

If `.venv` or `node_modules` are not yet installed:
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
cd ..\frontend
npm install
cd ..
```

---

## Step 3: Configure the Environment (`.env`)

1. Ensure `.env` exists at the repository root (copy from `.env.example` if missing):
   ```powershell
   if (-not (Test-Path .env)) { Copy-Item .env.example .env }
   ```
2. **Core Verified Settings (Defaults work offline):**
   - `DATABASE_URL=sqlite:///./eri.db`
   - `AUTO_COLLECTOR_ENABLED=true`
   - `AUTO_COLLECTOR_INTERVAL_SECONDS=10` *(default in `config.py`)*
   - `WATCH_DOWNLOADS_FOLDER=true` *(automatically detects newly downloaded files/`.eml` in `Downloads`)*
   - `MONITORED_FOLDER_PATH=./ERI-Monitored`
   - `ERI_OPERATING_MODE=live` *(default in `config.py`)*
   - `ERI_SEED_DEMO_DATA=false` *(default in `config.py` — no fake incidents on startup)*
3. **Optional External Integrations (Do NOT configure unless testing live external services):**
   - `IMAP_USER` / `IMAP_PASSWORD` (Gmail/IMAP App Password for live mailbox polling).
   - `SMTP_HOST` / `SMTP_USER` / `SMTP_PASSWORD` (for email OTP; defaults to honest `local_dev_preview`).
   - `ERI_USE_OLLAMA=true` (optional local Ollama `llama3.2`; deterministic mode runs by default).
   - **Security Note:** Never expose `.env` passwords, App Passwords, or `SECRET_KEY` on screen during the presentation.

---

## Step 4: Start the Backend

Open **Terminal 1** in VS Code:
```powershell
cd "c:\Users\DARSHAN TARWARE\3rd_Year\5th_Sem\06_Project\05_ERI_Project\00_ERI_Project\backend"
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

- **Expected Startup Output:**
  ```text
  INFO:     Uvicorn running on http://127.0.0.1:8000 (Press CTRL+C to quit)
  INFO:     Application startup complete.
  ```
- **Backend URL:** `http://127.0.0.1:8000` (Swagger Docs: `http://127.0.0.1:8000/docs`)
- **Health Check URL:** `http://127.0.0.1:8000/health` → returns `{"status":"ok","service":"eri-backend","operating_mode":"live"}`.
- **If it fails:** Check if port `8000` is already in use (`Get-NetTCPConnection -LocalPort 8000`) or verify `.venv\Scripts\Activate.ps1` is active.

---

## Step 5: Start the Frontend

Open **Terminal 2** in VS Code:
```powershell
cd "c:\Users\DARSHAN TARWARE\3rd_Year\5th_Sem\06_Project\05_ERI_Project\00_ERI_Project\frontend"
npm run dev
```

- **Expected Startup Output:**
  ```text
  VITE v5.4.x  ready in ... ms
  ➜  Local:   http://localhost:5173/
  ```
- **Frontend URL:** `http://localhost:5173`
- **If it fails:** Run `npm install` inside `frontend\` and check that Vite's `/api` proxy points to `127.0.0.1:8000`.
- *(Shortcut: `.\start_eri.ps1` from the project root launches both terminals automatically.)*

---

## Step 6: Verify the Complete System (Startup vs. Operational Monitoring)

1. Open `http://127.0.0.1:8000/health` → confirm `"status": "ok"`, `"operating_mode": "live"`.
2. Open `http://localhost:5173` → sign in with `admin@eri-sec.local` / `ERI-Admin-2026!`.
3. **Verify Dashboard (`/`):**
   - `System status: Monitoring` badge is visible.
   - `Connected agents` shows `4/4` (Email, File, Network, Log registered in `agent_statuses`).
   - `Monitored endpoints` shows `1` (your real local host registered automatically).
   - `Open incidents` is `0` on a fresh Live Mode database (honest empty state, not fake data).
4. **Verify Data-Source Health (`/integrations`):**
   - `Live Directory & Drop-Folder Watcher` → `active` / `connected_*`
   - `Host TCP Socket Snapshot (netstat)` → `active`
   - `Windows Event Log Collector` → `active` (reports `limited_non_admin` if non-elevated)
   - `IMAP Live Email Poller` → `not_configured` (honest until `.env` credentials are set)
5. **Distinguishing Startup vs. Operational Monitoring:**
   - *Successful startup* means FastAPI + SQLite + Vite are responding (`/health` returns `200`).
   - *Operational monitoring* means `_background_collector_loop` has executed at least one cycle (`CollectorHealthRecord` timestamps updated in `/integrations` and `/agents/manage`), and dropping a test file into `backend/ERI-Monitored/` produces a new finding in **Live Event Stream** within 30 seconds.

---

## Step 7: Prepare the Demonstration Environment

1. **Required Monitored Directories (auto-created by `config.py` / `local_collectors.py`):**
   - `backend/ERI-Monitored/`
   - `backend/collector_inbox/`
   - `backend/quarantine/`
2. **Safe Clean Reset (Before Evaluation):**
   - To reset to a clean Live Mode database without touching source code:
     ```powershell
     # Stop backend first (Ctrl+C), then:
     Remove-Item -ErrorAction SilentlyContinue backend\eri.db
     ```
   - Restart backend; `run_migrations` and `seed_database` recreate `ORG-001`, auth accounts, and your real local host.
3. **Prepare a Genuine Test `.eml` File (keep outside `ERI-Monitored/` until Screen 6):**
   Save `sample_phish.eml` on your Desktop (or `backend/`):
   ```powershell
   @'
   From: billing@spoofed-vendor-demo.xyz
   To: alice@acme-sme.local
   Subject: URGENT: Overdue Invoice Verification
   Authentication-Results: spf=fail dkim=fail dmarc=fail
   MIME-Version: 1.0
   Content-Type: text/plain; charset="utf-8"

   Please verify your account immediately at https://evil-demo-portal.xyz/login
   '@ | Set-Content -Encoding UTF8 .\sample_phish.eml
   ```
   *(Or use a `.eml` with an attachment—see `test_soc_orchestration.py`—to trigger Email + File + Network together!)*
4. **Avoiding Duplicate Incidents:**
   - Remove any previous test `.eml`/files from `backend/ERI-Monitored/` before starting a new demo. SHA-256 deduplication prevents re-scanning the exact same `.eml` bytes.
5. **LIVE vs. SCENARIO REPLAY:**
   - **LIVE:** Real files dropped in `ERI-Monitored/`, real `netstat`/DNS, real Windows App logs, real IMAP (if configured).
   - **SCENARIO REPLAY:** Click **Load Scenario Replay (Demo)** on `/` (`POST /api/replay/load`) **only** as an explicitly labeled fallback if you want pre-recorded multi-agent incidents (`INC-2026-001..003`).
