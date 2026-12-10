# ERI Step-by-Step Demo & Presentation Guide

Follow these exact steps in order during your demonstration. Everything below matches the live ERI application (`main` branch).

---

## 0. Before the Presentation (2 Minutes Setup)

1. Connect your laptop to your phone hotspot or Wi-Fi.
2. Optional: Clear any old test files from `backend\ERI-Monitored\` and keep your USB pen drive unplugged until Step 5.
3. Start ERI from the repository root (`00_ERI_Project`) in PowerShell:
   ```powershell
   .\start_eri.ps1
   ```
4. Confirm both servers are running:
   - Backend health: `http://127.0.0.1:8000/health`
   - Frontend: `http://localhost:5173/login`
5. Sign in with your `PLATFORM_OWNER_EMAIL` and `PLATFORM_OWNER_PASSWORD` from `.env` (`tarwaredarshan2@gmail.com` / `darshan1092006`).

---

## 1. Dashboard — `Security Overview` (`/`)

- **What to show:**
  - Top KPIs (`Open incidents`, `Critical & high findings`, `Agents with recorded tasks`, `Monitored endpoints`).
  - `Security Activity` chart (formatted in IST) and `Agent Health` cards (`Email`, `File`, `Network`, `Log` with millisecond latencies).
- **What to say:**
  > "ERI (Evidence-Based Risk Intelligence) is a multi-agent SOC triage platform. Unlike traditional antivirus that scans one file in isolation, ERI correlates Email, File, Network, and Endpoint Log evidence through a central Coordinator. Every metric on this dashboard comes directly from persisted database records—nothing is hardcoded."

---

## 2. Data Sources — `Integrations & Data Source Health` (`/integrations`)

- **What to show:**
  - `Drop-Folder & Monitored Directory` (`Active`, watching `ERI-Monitored` and `OneDrive\Desktop\Downloads` every 10s).
  - `IMAP Live Email Poller` (`ready`, read-only `BODY.PEEK[]` polling on `tarwaredarshan2@gmail.com`).
  - `Host TCP Socket Snapshot` (`Active`, local `netstat` + UDP + DNS cache).
  - `Windows Event Log Collector` (`Active`, `Application`, `System`, `Defender`, `Security`/`Sysmon`, USB).
  - Unconfigured feeds (`Standalone Endpoint Collector`, `External Threat Intelligence Feed`, `Local Ollama LLM`) honestly shown as `not configured` / `disabled`.
- **What to say:**
  > "ERI never fakes a green status. Here you can see our four live collectors polling every 10 seconds, while unconfigured external feeds are reported honestly as not configured."

---

## 3. Live Email + Attachment + URL Multi-Agent Demo (Showstopper)

- **Action:** Ask the professor to send a **new unread email** from their phone to `tarwaredarshan2@gmail.com`:
  - **Subject:** `Urgent invoice verify`
  - **Body:** `Please verify at http://verify-test-login.xyz`
  - **Attachment:** Any small `.pdf` or `.txt` file.
- **Wait 10–15 seconds** (do not upload anything manually).
- **What to show:**
  1. **Email Agent** (`/agents/email`): Refresh and point out the professor's email at the top with the green **`LIVE`** badge, `SPF/DKIM/DMARC` status, and extracted URL.
  2. **File Agent** (`/agents/file`): Show the extracted attachment with its **`LIVE`** badge, **SHA-256 hash**, and `Execution policy: Static Only` (files are never executed).
  3. **Incidents** (`/incidents`): Show the correlated incident combining **Email + File + Network** with its `Confidence %` score.

---

## 4. Live File Download & Network DNS Demo

1. **Live Browser Download:** Download any small `.pdf` in Chrome (saves to `OneDrive\Desktop\Downloads`). Wait 10s and refresh **File Agent** (`/agents/file`) to show it appear automatically under **`LIVE`**.
2. **Live Hotspot DNS Lookup:** Run in PowerShell:
   ```powershell
   nslookup test-beacon-demo.xyz
   ```
   Wait 10s and refresh **Network Agent** (`/agents/network`) to show the **`LIVE`** `.xyz` DNS alert and your laptop's hotspot IP (`local_host_telemetry` scope).
   > **Honest boundary:** "Laptop telemetry observes this host's interfaces, sockets, and DNS; monitoring other devices on a hotspot requires router/Zeek gateway telemetry."

---

## 5. Live USB & Windows Log Demo — `Log Agent` (`/agents/log`)

- **Action:** Plug in your USB pen drive (or run `eventcreate /L APPLICATION /T WARNING /SO ERI_Live_Test /ID 101 /D "Live test"` in PowerShell).
- **Wait 10 seconds** and refresh **Log Agent** (`/agents/log`).
- **What to show:** The **`LIVE`** row showing `Removable USB drive detected: <Drive> (<Volume>)` (or the Windows `Application` event).
- **What to say:**
  > "ERI records USB insertion as an observed event (`usb_device_observed`), not as 'data theft'—distinguishing observed facts from inferred behavior."

---

## 6. 7-Step Autonomous Network Agent (`/agents/network`)

- **What to show:**
  1. Click the **`C2 Beaconing`** preset tab → click **`Start Network Investigation`**.
     - Walk through the **7-Step PDAO Trace** (`PERCEPTION → DECISION → ACTION → OBSERVATION → REASSESSMENT`) and the **Final Security Assessment (SOC Report)** (`Possible C2 / Suspicious Network Activity`, `MITRE ATT&CK`, `Remaining Uncertainty`, and **`Download SOC Report (JSON)`**).
  2. Click **`Port Scanning`** → **`Start Network Investigation`** → show `Possible Port Reconnaissance` (`T1046`).
  3. Click **`Normal Traffic`** → **`Start Network Investigation`** → show `Benign Network Activity (INFORMATIONAL)`.

---

## 7. Coordinator, Explainability & Attack Graph

1. **Investigations** (`/investigations`): Click **`Run Network -> Endpoint Chain`** (or open the latest live `INV-...`) to show `PROPOSE → VALIDATE → DISPATCH → EXECUTE → CORRELATE` (`Depth 0 → Depth 1`).
2. **Agent Network** (`/agent-network`): Select the top `INV-...` from the dropdown and point out:
   - The **4-Agent Pipeline** (`STANDBY` vs `COMPLETED`)
   - **ERI Coordinator Inspector** + **5-axis Risk Radar**
   - **Investigation Swimlane Timeline**
3. **Correlations** (`/correlations`): Point out **Observed (Solid Blue)** vs **Inferred (Dashed Yellow)** relationships and **Relationship Provenance**.

---

## 8. Guardrails, Collaboration Metrics & Multi-Org Governance

1. **Collectors & Agents** (`/agents/manage`):
   - Show **Persisted Multi-Agent Collaboration Metrics** (`2-Agent`, `3-Agent`, `4-Agent`, `Parallel Waves`, `Delegation Success`, `Avg Task Time`).
   - Click **`Run Bounded Pipeline Test`** to show `completed`, `deduplicated`, and `skipped_limit` guardrails.
2. **Owner Console** (`/platform-owner`):
   - Show **Tenant Workspaces**, **New Organisation Requests** (`/request-access` + OTP + owner approval), **Owner Boundary** (tenant mailbox privacy), and **Owner Audit Log**.

---

## 9. Backup Plan (If Internet/Gmail Is Slow)

If the professor's email takes longer than 15 seconds due to network delay:
- Show **Data Sources** (`/integrations`) to prove IMAP is `ready`.
- Use **`Run Network -> Endpoint Chain`** in **Investigations** and **`Run Bounded Pipeline Test`** in **Collectors & Agents** to demonstrate live multi-agent orchestration, parallel waves, and guardrails immediately.


---

## ERI-X Investigation Workspace Demo Steps

1. **Open `/investigations` (`InvestigationWorkspace.tsx`):** Select an active or replayed investigation.
2. **Relationship Validation Panel:** Filter by `VALIDATED`, `WEAK`, `REJECTED`, and `UNAVAILABLE`. Point out that domain mentions without network telemetry (`MENTIONED_DOMAIN`) and user-only matches (`ASSOCIATED_WITH_USER`) remain `WEAK`, while device + hash/PID attribution (`EXECUTED_BY`) is `VALIDATED`.
3. **Confidence & Contradiction Panel:** Show `Agent Participation` vs. `Source Availability` separately, and note that scores are labeled `deterministic_heuristic_confidence` (not calibrated attack probabilities).
4. **Evidence Gaps & Approved Task Dispatch:** Click **Optimize Follow-Up Tasks** to preview scored recommendations (`Not Executed — Approval Required`), then click **Approve & Execute** to run authorized dispatch through `TaskValidator` + `TaskDispatcher` (with placeholder blocking, idempotency, and audit logging).
5. **Scenario Replay & Evaluation (`S01`–`S18`):** Replay a scenario (e.g., `S01` with `collector_outage` or `duplicate_events`) to demonstrate isolated collector-fault testing and exact-pair ground-truth `Rel Precision`, `Rel Recall`, and `False Assoc` metrics (see [docs/ERI_X_EVALUATION_REPORT.md](docs/ERI_X_EVALUATION_REPORT.md)).
