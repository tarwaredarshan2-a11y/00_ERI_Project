# ERI — Demo Timing Plans & Failure Recovery Guide

---

## PART A — Three Demonstration Timing Versions

### 1. 5-Minute Quick Demonstration
1. **0:00–0:45 (`/login` → `/`):** Sign in (`admin@eri-sec.local`), show `LIVE DATA`, `4/4` agents, `1` real host, `0` fake incidents.
2. **0:45–2:00 (Live `.eml` Drop):** Drop `sample_phish.eml` (with PDF attachment + external URL) into `backend/ERI-Monitored/`. Explain automatic 30s background detection while showing `/integrations` (`Live Data Source Health`).
3. **2:00–3:30 (`/agent-network` & `/investigations`):** Open the auto-created Investigation in **Agent Network** — show the 4-stage pipeline, solid/dashed graph edges, 5-axis Radar, and Swimlane Timeline.
4. **3:30–4:30 (`/incidents/:id`):** Open the generated Incident — show Risk breakdown, `observed` vs. `inferred` links, RBAC dry-run approval, and 13-section Report export.
5. **4:30–5:00:** Summarize honest limitations and conclusion.

### 2. 10–12 Minute Standard Academic Demonstration
- **0:00–1:30:** `/` Dashboard + problem statement (siloed alerts vs. ERI).
- **1:30–3:30:** Quick tour of the 4 specialist agents (`/agents/email`, `/agents/file`, `/agents/network`, `/agents/log`).
- **3:30–5:00:** `/integrations` & `/agents/manage` (live collectors, non-blocking loop, honest health).
- **5:00–8:00:** Drop `.eml` into `ERI-Monitored/` → show automatic pickup → inspect `/agent-network` (Pipeline + Situation Graph + Radar + Timeline) and `/investigations` (Proposals, Validation, Completion).
- **8:00–10:30:** `/correlations` + `/incidents/:id` (Risk formula, RBAC dry-run approval, 13-section export).
- **10:30–11:30:** Limitations, future scope, and `31/31` pytest verification.

### 3. 20-Minute Detailed Technical Demonstration
- Includes everything in the 10–12 minute plan **plus**:
  - Live `pytest` run (`31/31 passed`) in VS Code terminal.
  - Code walkthrough of `supervisor.py`, `task_validator.py`, `correlation.py`, and `risk.py`.
  - Showing `POST /api/investigations` + `POST /api/investigations/{id}/events` (late-event reassessment) + RBAC `403` vs `200` on `/api/responses`.
  - Explaining `backend/collector/eri_collector.py` offline buffering and SQLite schema (`19` tables, `migrations.py`).

---

## PART B — Failure Recovery & Backup Plan

| Problem During Demo | Exact Recovery Action |
| :--- | :--- |
| **Backend fails to start** | Check port `8000`: `Get-NetTCPConnection -LocalPort 8000`. Activate venv (`backend\.venv\Scripts\Activate.ps1`) and run `uvicorn app.main:app --port 8000`. |
| **Frontend fails to start** | Run `npm --prefix frontend install`, then `npm --prefix frontend run dev`. Verify backend is on `127.0.0.1:8000`. |
| **Database error / locked** | Stop backend (`Ctrl+C`), run `Remove-Item -ErrorAction SilentlyContinue backend\eri.db`, restart backend (auto-migrates & seeds cleanly). |
| **Login fails** | Verify `admin@eri-sec.local` / `ERI-Admin-2026!`. Check backend terminal for errors. |
| **Background collector hasn't run yet** | Wait up to `30s`, or go to `/agents/manage` and click **Run All Live Collectors Now** (`POST /api/agents/collectors/run-all`). |
| **`.eml` file not detected** | Ensure it is in `backend\ERI-Monitored\` (not `frontend\`), non-empty, not `.tmp`, and not a duplicate SHA-256 of an already-scanned file. |
| **An agent fails or times out** | Show the `failed` / `timeout` status in `/investigations` — explain this proves ERI's fault-tolerance (failures are visible, never hidden). |
| **Incident not generated** | Confirm the test `.eml`/file had `medium`+ risk indicators (e.g., `spf=fail`, urgent text, external URL, or PDF `/JavaScript`). Benign inputs intentionally do not create incidents. |
| **Network/IMAP unavailable or internet off** | Show `/integrations` (`not_configured` / offline), explain ERI works 100% offline with local collectors and `SIMULATED_BAD_IPS` watchlist. |
| **Running out of time / live fallback** | On `/` (**Dashboard**), click **Load Scenario Replay (Demo)** (`POST /api/replay/load`). **Explicitly state to the evaluator:** *"This is our pre-recorded Scenario Replay dataset (`RECORDED_DATA`) loaded for demonstration timing—never mixed with live telemetry."* |
