# ERI — Step-by-Step Live Presentation & Demo Guide

Use this guide during your live project demonstration. It walks you from **opening the VS Code terminal** to **presenting every screen, button, and talking point** in the exact working order of ERI.

---

## Before You Start (2-Minute Pre-Demo Check)

1. **Open the project folder in VS Code:**
   `c:\Users\DARSHAN TARWARE\3rd_Year\5th_Sem\06_Project\05_ERI_Project\00_ERI_Project`
2. *(Optional)* If you want a fresh, clean database before the presentation, delete `backend\eri.db` so it re-seeds cleanly on startup:
   ```powershell
   Remove-Item -ErrorAction SilentlyContinue backend\eri.db
   ```
3. **Run the quick backend verification test** in the VS Code terminal so you can show examiners all 6 core tests pass:
   ```powershell
   cd backend
   .\.venv\Scripts\pytest.exe tests/test_core_logic.py -v
   ```

---

## Step 1: Launch Backend & Frontend from VS Code Terminal

Open **two split terminals** in VS Code (`Ctrl + Shift + 5`):

### Terminal 1 — Backend (FastAPI)
```powershell
cd backend
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
- Wait until you see: `Uvicorn running on http://127.0.0.1:8000`
- *(Optional)* Show `http://127.0.0.1:8000/docs` in a browser tab if an examiner asks to see the REST API contracts.

### Terminal 2 — Frontend (React + Vite)
```powershell
cd frontend
npm run dev
```
- Open **`http://localhost:5173`** in your browser.

---

## Step 2: Authentication & Organisation Access Control

### Screen A: `/login`
- **What to show:**
  1. Type an invalid email (e.g., `test`) to show **email format validation**.
  2. Type the password and click the **Eye icon** to demonstrate the **Show/Hide Password** toggle.
- **What to say:** *"ERI enforces multi-tenant organisation isolation. Users cannot sign in freely—new analysts or departments must request access."*

### Screen B: `/request-access` (Optional 20-second highlight)
- Click **Request Access** on the login page.
- Show the two tabs: **Join Organisation** vs. **New Organisation** (department/org onboarding).
- Go back to `/login` and sign in as Administrator:
  - **Email:** `admin@eri-sec.local`
  - **Password:** `ERI-Admin-2026!`
- *(If you submitted a test request, open `/users-devices` to show the **Pending Access Requests** approval table.)*

---

## Step 3: Overview Dashboard (`/`)

- **When:** Right after login.
- **What to point out on screen:**
  1. **KPI Cards:** Total Agents (`4`), Monitored Endpoints (`30`), Open Incidents, High/Critical Findings.
  2. **Security Activity Chart:** Toggle `24h` / `7d` / `30d` to show real timestamp-bucketed DB counts.
  3. **Agent Health & Recent Incidents:** Shows all 4 specialist agents are active.
- **Key talking point:** *"ERI is not a replacement for a firewall or antivirus—it sits above them as an investigation and cross-source correlation layer."*

---

## Step 4: Walk Through the 4 Agents in Working Sequence

Present the 4 agents in the **natural attack-to-endpoint order**:

### 4.1 Email Security Agent (`/agents/email`)
- **Action:** Leave the pre-filled suspicious invoice sample (or upload a `.eml` file) and click **Analyse Email**.
- **What to point out:**
  1. **4-Module Component Scores:** `Sender`, `URL`, `Content`, `Attachment` (`0–100` each) + **Weighted Risk Score** + **`QUARANTINE` / `WARN` / `ALLOW`** recommendation.
  2. **Honest Auth Notice:** Point out the amber notice explaining that `SPF/DKIM/DMARC` values from `Authentication-Results` are **reported by the upstream mail server**, not cryptographically verified via live DNS in offline mode.

### 4.2 File Security Agent (`/agents/file`)
- **Action:** Upload any small test file (e.g., a `.txt` or `.pdf` sample) and click **Inspect File**.
- **What to point out:**
  1. **Static Safety:** File is quarantined with a server-generated UUID name and **never executed**.
  2. **Checks Performed:** SHA-256 hash, magic-byte vs. extension mismatch, YARA-style pattern hits, and extracted embedded URLs/domains.

### 4.3 Network Security Agent (`/agents/network`)
- **Action:** Click **Analyse Network Events** on the sample flow JSON (`dst_port: 4444`, `domain: login-verify-acme.xyz`).
- **What to point out:**
  1. **7-Step Autonomous Investigation Trace:** Show the cards for `Step 1: analyze_pcap` → `analyze_dns` → `analyze_ports` → `detect_beaconing` → `check_ip_reputation` → `search_network_logs` → `get_mitre_context`.
  2. **Honest Scope:** Mention it runs deterministically offline by default (or optional local Ollama `llama3.2`), and `check_ip_reputation` uses a local watchlist.

### 4.4 Endpoint Log Analysis Agent (`/agents/log`)
- **Action:** Click **Analyse Log Events** on the sample endpoint log JSON (`winword.exe -> powershell.exe -EncodedCommand ...`).
- **What to point out:** *"Network traffic alone cannot prove code ran on the machine. The Log Agent provides host-level corroboration using Sigma-style process lineage and auth-sequence rules."*

---

## Step 5: Bounded Multi-Agent Pipeline & Level 2 Collectors (`/agents/manage`)

- **Action:** Click **"Run Bounded Pipeline Test"**.
- **What to point out in the Communication Trace Table:**
  - Show how Email Agent triggers Coordinator → Network Agent → Log Agent, while **guardrails** actively stop uncontrolled loops:
    - `deduplicated` (removes duplicate domains)
    - `skipped_invalid` (ignores internal `.local` / benign domains)
    - `skipped_limit` (caps follow-ups at `MAX_FOLLOWUP_INDICATORS = 3` + `5.0s` timeout)
- **Also point out:** **Level 2 Local Telemetry Collectors** below (`collector_inbox/` drop-folder scanner + Zeek adapter) with their explicit Scope & Limitation cards.

---

## Step 6: Incident Investigation & Transparent Risk (`/incidents/INC-2026-001`)

- **Action:** Open **Incidents** (`/incidents`) and click **`INC-2026-001`** (or the newly correlated incident you just created).
- **What to point out from top to bottom:**
  1. **Transparent Risk Assessment Card:** Show that **Severity** (Impact), **Confidence** (Coverage %), and **Risk Score** (`0–100`) are separated, with the exact formula displayed.
  2. **Why Events Are Connected:** Show the list of cross-agent links labeled **`observed`** (exact shared entity) vs. **`inferred`** (temporal proximity).
  3. **Four-Agent Evidence Chain & Timeline:** Click tabs (`Email`, `File`, `Network`, `Log`) to inspect `finding_id`, `evidence_id`, `raw_excerpt`, and `limitations`.
  4. **Human-in-the-Loop Action Approval:** Approve a recommended action (agents never auto-block without analyst approval) and click **Export Report** to download the Markdown investigation report.

---

## Step 7: Investigation Graph (`/correlations`)

- **Action:** Open **Correlation Explorer** (`/correlations`).
- **What to point out:**
  - **Solid Blue Edges (`observed`)** vs. **Dashed Amber Edges (`inferred`)**.
  - Click any node to inspect its metadata, and point out the **Relationship Provenance** panel on the right explaining *why* each edge exists.

---

## Quick Troubleshooting During Demo

| Issue | Fix |
| --- | --- |
| Port `8000` or `5173` already in use | Run `Stop-Process -Name uvicorn,node -ErrorAction SilentlyContinue` or close old terminals |
| PowerShell blocks `.venv\Scripts\Activate.ps1` | Run `Set-ExecutionPolicy -Scope Process RemoteSigned` first |
| Want to reset demo database | Stop backend, run `Remove-Item backend\eri.db`, restart `uvicorn` |
