# ERI — Step-by-Step Live Presentation & Speaker Script

Use this guide during your final presentation. For **every screen and step**, you have the exact **terminal commands / clicks** and a **ready-to-speak script ("What to Speak")**.

---

## Pre-Demo Setup (Before Examiners Arrive)

1. Open the project in VS Code: `c:\Users\DARSHAN TARWARE\3rd_Year\5th_Sem\06_Project\05_ERI_Project\00_ERI_Project`
2. *(Optional)* Reset to a clean Live Mode database:
   ```powershell
   Remove-Item -ErrorAction SilentlyContinue backend\eri.db
   ```
3. *(First-time only, if `.venv` or `node_modules` are missing)*:
   ```powershell
   Copy-Item -ErrorAction SilentlyContinue .env.example .env
   cd backend; python -m venv .venv; .\.venv\Scripts\pip.exe install -r requirements.txt; cd ..
   cd frontend; npm install; cd ..
   ```
4. Run the automated verification suite in VS Code Terminal so you can show `31/31 passed` + labeled benchmark metrics:
   ```powershell
   cd backend
   .\.venv\Scripts\pytest.exe tests/test_core_logic.py tests/test_evaluation_metrics.py tests/test_soc_orchestration.py tests/test_coordinated_intelligence.py tests/test_live_collectors.py tests/test_real_world_situations.py -v -s
   ```
5. **Quick Launch:** Run `.\start_eri.ps1` from the project root (or use the two split terminals below).

---

## Step 1: Launch Backend & Frontend in VS Code Split Terminals

Open **two split terminals** in VS Code (`Ctrl + Shift + 5`):

### Terminal 1 — Backend (FastAPI — Live Mode by Default)
```powershell
cd backend
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

> **Note on Live Mode vs. Scenario Replay:** By default (`ERI_OPERATING_MODE=live`), ERI starts with `0` fake incidents and monitors your real host (`ERI-Monitored/`, `collector_inbox/`, `netstat`/DNS, Windows Event Logs). For a pre-populated demo, click **"Load Scenario Replay (Demo)"** on the Overview page (`POST /api/replay/load`).

### Terminal 2 — Frontend (React + Vite)
```powershell
cd frontend
npm run dev
```

Open **`http://localhost:5173`** in your browser.

> **What to Speak (Opening):**
> *"Good morning/afternoon everyone. Today we are presenting **ERI — Evidence-Based Risk Intelligence**. Firewalls filter network traffic and Antivirus blocks known files, but they generate isolated alerts. ERI sits above them as a local-first, 4-agent cybersecurity investigation platform that connects **Email**, **File**, **Network**, and **Endpoint Log** evidence into one explainable incident report."*

---

## Step 2: Login, Email Validation, OTP & Access Control (`/login`, `/request-access`, `/users-devices`)

### What to Click
1. On `/login`, type an invalid email like `test` → show the validation error.
2. Type a password and click the **Eye icon** → show the **Show/Hide Password** toggle.
3. Click **Request Access** (`/request-access`) → show **Join Organisation** vs. **New Organisation** + **6-digit Email OTP verification** (SMTP or local dev preview).
4. Return to `/login` and sign in as Admin:
   - **Email:** `admin@eri-sec.local`
   - **Password:** `ERI-Admin-2026!`
5. Open **Users & Devices** (`/users-devices`) → show **Allowed Email Invites**, **Pending Access Requests** (with `Verified` / `Pending OTP` status), and **Revoke / Restore** website access buttons.

> **What to Speak:**
> *"First, our authentication layer enforces strict organisation isolation. Users cannot log in freely. New analysts or departments must request access at `/request-access`, verify their email ownership via a 6-digit OTP—which supports real SMTP or an honest local preview mode—and receive explicit administrator approval or a pre-authorised invite in Users & Devices."*

---

## Step 3: Overview Dashboard (`/`)

### What to Click
1. Navigate to **Overview** (`/`).
2. Toggle the **Security Activity** chart between `24h`, `7d`, and `30d`.
3. Point to the **4 Agent Health** cards and **Recent Incidents**.

> **What to Speak:**
> *"On the Overview dashboard, all KPIs and activity charts are computed from actual database timestamps—never hardcoded. We can see all four specialist agents are active: Email Security, File Security, Network Security, and Endpoint Log Analysis."*

---

## Step 4: Walk Through the 4 Specialist Agents in Working Sequence

### 4.1 Email Security Agent (`/agents/email`)
- **What to Click:** Submit the pre-filled suspicious invoice email (or upload a `.eml` file with an attachment) and click **Analyse Email**.
- **What to Point Out:** `Sender`, `URL`, `Content`, `Attachment` module scores, Weighted Risk Score, `QUARANTINE` recommendation, automatic Email→File attachment handoff, and the amber notice on header-reported vs. unverified DNS auth.

> **What to Speak:**
> *"Attack investigations usually start at the inbox. Our Email Security Agent follows a three-pillar Perception, Decision, and Action architecture with four independent scoring modules: Sender, URL, Content, and Attachment. When an `.eml` has attachments, ERI automatically extracts their bytes and hands them to the File Agent so both findings merge into one incident. Notice also that ERI explicitly states `Authentication-Results` headers are reported by the upstream mail server and not cryptographically verified via live DNS in offline mode."*

### 4.2 File Security Agent (`/agents/file`)
- **What to Click:** Upload any test file (e.g., a `.pdf` or `.txt`) and click **Inspect File**.
- **What to Point Out:** Server-generated UUID quarantine name, SHA-256 hash, magic-byte vs. extension check, YARA-style rules, and extracted URLs.

> **What to Speak:**
> *"Next is the File Security Agent. Uploaded files are stored safely in quarantine using a server-generated UUID and are never executed on the host. It computes the SHA-256 hash, checks magic bytes against the file extension to catch disguised executables, runs YARA-style pattern matching, and extracts embedded URLs so the Coordinator can link them to network activity."*

### 4.3 Network Security Agent (`/agents/network`)
- **What to Click:** Click **Analyse Network Events** on the sample flow JSON (`dst_port: 4444`, `domain: login-verify-acme.xyz`).
- **What to Point Out:** The **7-Step Autonomous Investigation Trace** cards below (`analyze_pcap` → `analyze_dns` → `analyze_ports` → `detect_beaconing` → `check_ip_reputation` → `search_network_logs` → `get_mitre_context`).

> **What to Speak:**
> *"Third in the chain is the Network Security Agent. Instead of a single static rule, it runs a bounded 7-step investigation loop—Perception, Decision, Action, Observation, Reassessment, and Finalize—across nine tools including DNS entropy, C2 ports, and beaconing checks, with optional local Ollama Llama 3.2 support and MITRE ATT&CK context. We honestly disclose that `analyze_pcap` summarises supplied flow metadata and `check_ip_reputation` uses a local simulated watchlist."*

### 4.4 Endpoint Log Analysis Agent (`/agents/log`)
- **What to Click:** Click **Analyse Log Events** on the sample endpoint log (`winword.exe -> powershell.exe -EncodedCommand`).

> **What to Speak:**
> *"Finally, network traffic alone cannot prove code actually executed on a host. Our Log Analysis Agent inspects endpoint process lineage—such as Word spawning encoded PowerShell—and temporal login-failure sequences using Sigma-style rules to provide host-level corroboration."*

---

## Step 5: Agent Network, Investigation Workspace & Live Collectors (`/agent-network`, `/investigations`, `/agents/manage`)

### What to Click
1. Open **Agent Network** (`/agent-network`) → show the **4-Stage Live Pipeline Cards**, the **Cyber Situation Graph** (solid = observed/executed, dashed = proposed/inferred), the **5-Axis Risk Radar**, and the **Investigation Swimlane Timeline**.
2. Open **Investigations** (`/investigations`) → click **`Run Network → Endpoint Chain`** to trigger live dynamic coordination (`PROPOSE → VALIDATE → DISPATCH → STATE UPDATE`).
3. Open **Collectors & Agents** (`/agents/manage`) → click **`Run All Live Collectors Now`** (or drop a `.eml`/file into `ERI-Monitored/`).

> **What to Speak:**
> *"A major risk in multi-agent systems is uncontrolled cascading—for example, if an email contains 30 URLs, should it trigger 30 network scans? No. Our Bounded Orchestrator validates indicators, removes duplicates (`deduplicated`), ignores internal domains (`skipped_invalid`), gates on medium-or-higher risk, and enforces a strict cap of 3 follow-up indicators (`skipped_limit`) and a 5-second timeout, logging every step in `AgentCommLog`. Below that, our Level 2 Autonomous Collectors run every 30 seconds across four sources: an IMAP live email poller, a stable-file watcher on `ERI-Monitored/`, a host `netstat` socket snapshot, and Windows Event Logs—plus our standalone `eri_collector.py` endpoint script that buffers offline and streams over HTTP."*

---

## Step 6: Incident Investigation & Transparent Risk (`/incidents/INC-2026-001`)

### What to Click
1. Open **Incidents** (`/incidents`) → click **`INC-2026-001`**.
2. Point to **Transparent Risk Assessment** (`Severity` vs `Confidence` vs `Risk Score` + formula).
3. Point to **Why Events Are Connected** (`observed` vs `inferred`).
4. Click through the **4-Agent Evidence Tabs**, approve a recommended action, and click **Export Report**.

> **What to Speak:**
> *"Here is where everything comes together. On the Incident Investigation page, ERI separates Severity (impact), Confidence (evidence coverage), and the calculated Risk Score with the exact formula visible to the analyst. Below that, ERI explains exactly why events are connected—distinguishing directly observed entity matches from inferred temporal links. Every finding is traceable to its raw excerpt and limitations, and containment actions always require human-in-the-loop approval before exporting a Markdown report."*

---

## Step 7: Investigation Graph (`/correlations`)

### What to Click
1. Open **Correlation Explorer** (`/correlations`).
2. Click a node in the graph and point to **Relationship Provenance** on the right.

> **What to Speak:**
> *"Finally, in the Correlation Explorer, analysts can visually trace users, files, domains, IPs, and devices. Solid blue lines represent directly observed relationships, while dashed amber lines represent inferred links, with full provenance shown on the right."*

---

## Step 8: Optional Supporting Pages (If Examiners Ask)

- **`/reports` (Reports & Analytics):** Show live severity/status/agent charts and click **Export CSV**. *"All analytics are aggregated directly from SQLite/PostgreSQL."*
- **`/integrations` (Integrations):** Show connector permissions and status toggles. *"Connector toggles manage configuration state, while active Level 2 ingestion runs through `local_collectors.py` and `eri_collector.py`."*
- **`/settings` (System Settings):** Show retention days, max upload MB, and human-approval policy toggles.

---

## Closing Statement (For Viva Panel)

> *"To summarise, ERI is a Level 2 functional prototype that connects Email, File, Network, and Endpoint Log evidence into an explainable investigation layer—without replacing firewalls or antivirus, and without fabricating metrics or executing untrusted files. Thank you, we are ready for your questions."*
