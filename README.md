# ERI — Evidence-based Risk Intelligence

**Four specialist AI agents. One evidence-driven cybersecurity investigation system.**

ERI is a multi-agent cybersecurity investigation and decision-support platform designed to analyse and correlate security findings across **Email Security**, **File Security**, **Network Security**, and **Endpoint Log Analysis**.

---

## Implementation Status

| Component | Status | Notes |
| --- | --- | --- |
| FastAPI Backend & Auth (PBKDF2 + HS256 JWT + Org Access Requests) | **Implemented** | `backend/app/main.py`, `backend/app/api/routes/auth.py` |
| Email Security Agent (3-pillar 4-module weighted scoring, reported vs. independent auth) | **Implemented** | `backend/app/agents/email_agent/analyzer.py` |
| File Security Agent (Quarantine, SHA-256, magic bytes, YARA patterns, URLs, ZIP) | **Implemented** | `backend/app/agents/file_agent/analyzer.py` |
| Network Security Agent (7-step investigation loop, 9 tools, MITRE ATT&CK, optional Ollama) | **Implemented** | `backend/app/agents/network_agent/analyzer.py` |
| Log Analysis Agent (Sigma-style process lineage, encoded PowerShell, auth sequences) | **Implemented** | `backend/app/agents/log_agent/analyzer.py` |
| ERI Coordinator, Risk Engine & Bounded Orchestrator | **Implemented** | `backend/app/coordinator/correlation.py`, `risk.py`, `orchestrator.py` |
| Level 2 Local Collectors (Drop-Folder Scanner, Zeek TSV Adapter) | **Implemented** | `backend/app/collectors/local_collectors.py` |
| React + TypeScript Enterprise Dashboard (15 pages, Risk Breakdown, Comms Trace) | **Implemented** | `frontend/src/pages/` |
| Live DNS/DKIM Crypto Verification, ClamAV, Live Zeek Daemon / LLM RAG | **Planned / Optional** | Documented in agent limitations |

---

## Prerequisites

Ensure the following are installed on your machine:

- **Python** `3.11+` (tested on Python `3.14`)
- **Node.js** `18+` / LTS (tested on Node `v24.18.0`)
- **npm** `9+` (tested on npm `11.16.0`)
- **Database:** SQLite is used automatically out of the box (`sqlite:///./eri.db`) so no external database server is required for local development. PostgreSQL is supported via `DATABASE_URL` in `.env`.

---

## How to Run This Project (Complete Step-by-Step Guide)

### Option A — One-Command Launch (Windows PowerShell)

If you have already installed dependencies (or after running the setup steps below once), run from the repository root:

```powershell
.\start_eri.ps1
```

This opens two PowerShell windows:
- **Backend API:** `http://127.0.0.1:8000` (Swagger docs at `http://127.0.0.1:8000/docs`)
- **Frontend UI:** `http://localhost:5173`

---

### Option B — Manual Setup & Launch (Recommended First Time)

#### 1. Configure Environment Variables (Optional for Local Defaults)

Copy `.env.example` to `.env` if you want to customise ports, upload limits, or PostgreSQL:

```powershell
Copy-Item .env.example .env
```

Default local values work without editing `.env`.

#### 2. Set Up and Start the Backend (FastAPI)

Open a terminal in the repository root:

```powershell
cd backend
python -m venv .venv
```

Activate the virtual environment:
- **Windows PowerShell:**
  ```powershell
  .\.venv\Scripts\Activate.ps1
  ```
- **Linux / macOS:**
  ```bash
  source .venv/bin/activate
  ```

Install Python dependencies:

```powershell
pip install -r requirements.txt
```

Start the FastAPI server:

```powershell
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

On first startup, the backend automatically:
1. Creates all database tables in `backend/eri.db`.
2. Seeds the default organisation (`Acme SME Holdings`), 4 specialist agents, 30 monitored endpoints, 7 integrations, and 4 baseline incidents (including `INC-2026-001`).

Verify the backend is healthy by opening `http://127.0.0.1:8000/health` (returns `{"status":"ok","service":"eri-backend"}`) or `http://127.0.0.1:8000/docs`.

#### 3. Set Up and Start the Frontend (React + Vite)

Open a **second** terminal in the repository root:

```powershell
cd frontend
npm install
npm run dev
```

Vite will start the development server at:
- **Frontend URL:** `http://localhost:5173`

All `/api/*` and `/health` requests from Vite are automatically proxied to `http://127.0.0.1:8000`.

---

## Default Login Credentials & Access Requests

Sign in at `http://localhost:5173/login` using either seeded account (with email format validation and password show/hide toggle), or submit an access request at `http://localhost:5173/request-access` to join an existing organisation/department or request a new organisation workspace. Pending requests are reviewed by administrators under **Users & Devices** (`/users-devices`).

| Role | Email | Password |
| --- | --- | --- |
| **Administrator** | `admin@eri-sec.local` | `ERI-Admin-2026!` |
| **SOC Analyst** | `analyst@eri-sec.local` | `ERI-Analyst-2026!` |

---

## ERI Positioning (vs. Firewall & Antivirus)

ERI is **not** a replacement for a firewall or antivirus. It functions as an **investigation and cross-source correlation layer** above existing controls:
- **Firewall**: Network traffic filtering -> produces network alerts/flows.
- **Antivirus**: Malware prevention/detection -> produces file alerts.
- **ERI**: Consumes Email, File, Network, and Endpoint Log evidence, correlates shared entities, builds an observed vs. inferred investigation graph, and supports analyst decisions.

---

## Verifying & Testing the Project

### 1. Run Backend Automated Tests

```powershell
cd backend
.\.venv\Scripts\pytest.exe tests/test_core_logic.py -v
.\.venv\Scripts\pytest.exe -v
```

`tests/test_core_logic.py` verifies the Email Auth reported-vs-independent distinction, Transparent Risk Engine, Explainable Correlation, Bounded Orchestrator guardrails (validation, deduplication, max 3 indicators), Level 2 collectors/Zeek adapter, and Access Request approval flow. `tests/test_eri.py` runs full ASGI HTTP tests.

### 2. Build Frontend for Production

```powershell
cd frontend
npm run build
```

This runs TypeScript type-checking (`tsc -b`) and builds the production bundle into `frontend/dist/`.

### 3. Try the Multi-Agent Workflow in the UI

1. **Overview (`/`):** View live KPIs, Security Activity chart (`24h` / `7d` / `30d`), Agent Health, and Recent Incidents.
2. **Incident Investigation (`/incidents/INC-2026-001`):** Inspect the 4-agent evidence chain (`E-101`, `F-205`, `N-304`, `L-402`), click timeline events, filter evidence tabs, approve human-in-the-loop recommended actions, and export a Markdown report.
3. **Live Agent Analysis (`/agents/email`, `/agents/file`, `/agents/network`, `/agents/log`):** Submit an `.eml` or email fields, upload a file to static quarantine, or ingest network/log JSON events. If findings share entities (`domain`, `user`, `file_hash`, `ip`, `device`), the **ERI Coordinator** automatically correlates them into an incident.
4. **Correlation Explorer (`/correlations`):** View the interactive React Flow entity graph distinguishing **direct observed** relationships (solid lines) from **inferred** relationships (dashed lines).

---

## Troubleshooting

- **Port 8000 or 5173 already in use:** Stop any existing `uvicorn` or `node` processes, or change the port in `vite.config.ts` / `uvicorn --port`.
- **Resetting the local database:** Stop the backend, delete `backend/eri.db`, and restart `uvicorn app.main:app --reload` to re-create and re-seed fresh data.
- **PowerShell execution policy error on `.venv\Scripts\Activate.ps1`:** Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` or invoke `.\.venv\Scripts\uvicorn.exe` directly without activating.
