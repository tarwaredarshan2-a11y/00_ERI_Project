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

| Capability | Firewall | Antivirus | SIEM / XDR | ERI's Intended Role |
| --- | --- | --- | --- | --- |
| Network traffic filtering | Yes | Limited | Monitoring | Analyse network evidence |
| Malware detection | Limited | Yes | Through integrations | Static file investigation |
| Phishing detection | Limited | Yes (product-dependent) | Through integrations | Email investigation |
| Endpoint monitoring | No | Yes (product-dependent) | Through integrations | Endpoint log investigation |
| Cross-source correlation | Limited | Limited | Yes | **Core functionality** |
| Incident reconstruction | No | Limited | Yes | **Core functionality** |
| Evidence relationship graph | Generally no | Generally no | Some platforms | **Core functionality** |
| Analyst investigation report | No | Limited | Yes | **Core functionality** |

```text
Firewall (Network alerts) ──┐
                            ├──▶ ERI Coordinator ──▶ Evidence Correlation & Risk Engine
Antivirus (File alerts)  ───┘           ▲
                                        │
                          Email + Endpoint Log Agents
```

---

## Architecture, Technical & Theoretical Guide (All 4 Agents + Coordinator)

This section is designed so any team member or reviewer can understand the **theory, implementation, formulas, boundaries, and viva talking points** of every component in ERI.

### Unified Multi-Agent Workflow & Shared Contract
All four specialist agents run independently or via the Coordinator's bounded pipeline, and every agent emits the **same normalised `FindingSchema`** (`backend/app/schemas/finding.py`):
- **Identity & Provenance:** `finding_id`, `evidence_id`, `agent_name`, `source_id`, `method`, `hash_ref`, `raw_excerpt`, `limitations`.
- **Assessment:** `severity` (`informational` → `critical`), `confidence` (`low`/`medium`/`high`), `confidence_method`.
- **Correlation Entities:** `entities` (`user`, `sender`, `domain`, `file_hash`, `ip`, `device`).

---

### Agent 1: File Security Agent (`backend/app/agents/file_agent/analyzer.py`)
- **Problem Solved:** Identifies malicious or disguised files (e.g., spoofed PDFs, macro-laden documents, EICAR/script payloads, embedded C2 URLs) **without executing them**.
- **Theoretical Basis:** Static malware triage, cryptographic hashing (integrity/provenance), file-header (magic-byte) verification against MIME/extension spoofing, and YARA-style signature matching.
- **Technical Pipeline:**
  1. **Safe Quarantine & Hashing:** Stores uploaded bytes safely in `QUARANTINE_DIR` and computes **SHA-256** (`hash_ref`) for deduplication and correlation.
  2. **Magic-Byte Validation:** Checks file headers (`%PDF-`, `PK\x03\x04`, `MZ`, `\x7fELF`, PNG/JPEG) against the claimed filename extension to catch disguised executables.
  3. **YARA-Style Pattern Engine:** Scans bytes for `EICAR_Test_Signature`, `PDF_Embedded_JavaScript` (`/JavaScript`, `/OpenAction`), `Office_Macro_AutoExec` (`AutoOpen`, `Document_Open`), `Suspicious_PowerShell_Payload` (`IEX`, `-EncodedCommand`), and `Credential_Form_Action`.
  4. **Archive & URL Extraction:** Inspects `.zip` member listings safely (without executing) and extracts embedded `http(s)://` URLs/domains so the Coordinator can link them to Email and Network findings.
- **Limitations (Viva Honest Answer):** Static analysis only — does not execute files in a dynamic sandbox or replace a kernel-level Antivirus engine.

---

### Agent 2: Email Security Agent (`backend/app/agents/email_agent/analyzer.py`)
- **Problem Solved:** Detects phishing, Business Email Compromise (BEC), spoofed senders, credential harvesting links, and risky attachments.
- **Theoretical Basis:** RFC 5322 (Internet Message Format), RFC 2045 (MIME), RFC 7208/6376/7489 (SPF/DKIM/DMARC concepts), lexical URL analysis, and social-engineering heuristics.
- **Architecture — Three Pillars (`Perception → Decision → Action`):**
  1. **Perception (Parser):** Parses `.eml` payloads or structured fields (`From`, `To`, `Reply-To`, `Subject`, `Body`, `Authentication-Results`, `DKIM-Signature` presence, URLs, attachments).
  2. **Four Independent Analysis Modules (each scored `0–100`):**
     - **Sender (`S`):** Invalid format (+30), suspicious domain keywords (+25), `>=2` hyphens (+15), domain length > 30 (+10), `Reply-To` mismatch (+20), plus reported `SPF` (+15) / `DKIM` (+25) / `DMARC` (+25) failures.
     - **URL (`U`):** Unencrypted HTTP (+15), phishing keywords (+15), `>=2` hyphens (+15), IPv4 host (+25), URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, etc.) (+20), `@` obfuscation (+20).
     - **Content (`C`):** Credential requests (+30), urgency (+20), threats (+20), financial/wire requests (+20), verification requests (+15).
     - **Attachment (`A`):** Executable extensions (`.exe`, `.ps1`, `.vbs`, etc.) (+60), macro-enabled Office (`.docm`, `.xlsm`, `.pptm`) (+40), archives (+20), multiple extensions (+30), suspicious keywords (+10).
  3. **Decision (Weighted Risk Formula + Safeguard):**
     $$R_b = 0.20S + 0.25U + 0.35C + 0.20A$$
     $$R = \min(100, \operatorname{round}(R_b) + B)$$
     where bonus $B \in \{0, 5, 15, 25\}$ depends on critical indicators (`0`, `1`, `2`, `3+`). **Safeguard:** If `A >= 60` (executable attachment), $R$ is floored at `65` (`High` / `QUARANTINE`) so low text/URL scores cannot dilute a dangerous attachment.
  4. **Action & Auth Distinction:** Maps $R$ to `ALLOW` (`0–24`), `WARN` (`25–49`), or `QUARANTINE` (`50–100`), and explicitly separates **header-reported** `Authentication-Results` (`reported_auth_results`) from **offline/unverified** DNS/cryptographic checks (`independent_verification`).
- **Limitations (Viva Honest Answer):** Rule/heuristic-based (no semantic NLP/ML); `Authentication-Results` headers are self-reported by upstream MTAs and not cryptographically verified via live DNS in offline mode.

---

### Agent 3: Network Security Agent (`backend/app/agents/network_agent/analyzer.py`)
- **Problem Solved:** Investigates suspicious network flows, C2 beaconing, unusual ports, DNS tunneling/DGA-like high-entropy domains, and large outbound transfers.
- **Theoretical Basis:** Shannon entropy for DGA/tunneling DNS detection, periodic beacon jitter analysis, and MITRE ATT&CK mappings (`T1046` Network Service Scanning, `T1071.001` Web Protocols C2, `T1041` Exfiltration Over C2 Channel).
- **Architecture — Bounded 7-Step Investigation Loop (`MAX_STEPS = 7`):**
  `Perception → Decision → Action → Observation → Reassessment → Finalize`
  - **Modes:** Runs deterministically offline by default, or uses **Ollama (Llama 3.2)** for tool-selection JSON decisions when `ERI_USE_OLLAMA=true` (falling back safely to deterministic selection if Ollama is unavailable).
  - **9 Registered Tools:**
    1. `analyze_pcap` — summarises supplied flow metadata.
    2. `detect_beaconing` — checks connection counts, periodic intervals, and jitter.
    3. `check_ip_reputation` — checks destination IPs against a local simulated watchlist.
    4. `find_related_hosts` — identifies internal source hosts contacting the same destination.
    5. `analyze_ports` — flags C2-associated ports (`4444`, `5555`, `1337`, `6667`, `31337`, `9001`) and multi-port scans.
    6. `analyze_dns` — flags suspicious TLDs (`.xyz`, `.top`, `.tk`, `.click`, `.zip`, `.gq`, `.ml`), long domains (`>55`), and high Shannon entropy (`>3.8`).
    7. `search_network_logs` — flags large outbound transfers (`>50 MB`).
    8. `request_log_agent_investigation` — recommends Endpoint Log corroboration via the Coordinator.
    9. `get_mitre_context` — attaches contextual ATT&CK techniques.
- **Limitations (Viva Honest Answer):** `analyze_pcap` summarises supplied flow JSON/Zeek records (not a raw deep-packet PCAP parser); `check_ip_reputation` uses a local simulated watchlist; MITRE mappings provide investigation context, not proof of compromise.

---

### Agent 4: Endpoint Log Analysis Agent (`backend/app/agents/log_agent/analyzer.py`)
- **Problem Solved:** Corroborates whether an email, file, or network event resulted in suspicious execution or authentication abuse on an endpoint.
- **Theoretical Basis:** Sigma-style process-lineage rules and temporal authentication sequence analysis.
- **Detection Rules:**
  - **Office/PDF Child Process Lineage:** Flags `winword.exe`, `excel.exe`, `outlook.exe`, or `acrord32.exe` spawning `powershell.exe`, `cmd.exe`, `wscript.exe`, or `mshta.exe` (`High`).
  - **Obfuscated PowerShell:** Regex detection of `-enc`, `-EncodedCommand`, or `FromBase64String` (`High`).
  - **Privilege Escalation:** Detects `sudo`, `SeDebugPrivilege`, `net localgroup administrators`, `usermod -aG` (`Medium`).
  - **Temporal Auth Sequence:** Detects `>=3` failed logins (`auth_fail`/`failed_login`) followed by `auth_success` (`High`), or `>=5` repeated failures (`Medium`).
- **Limitations (Viva Honest Answer):** Analyses ingested JSON/Sysmon/Windows Event Log batches; does not install a kernel-level EDR driver.

---

### Central Coordinator, Risk Engine & Bounded Orchestration
- **Cross-Agent Correlation (`backend/app/coordinator/correlation.py`):** Matches findings within a **24-hour window** in the same organisation across 5 entity keys (`domain`, `file_hash`, `user`, `ip`, `device`). Explicitly labels links as **`observed`** (exact shared entity) or **`inferred`** (temporal proximity).
- **Transparent Risk Engine (`backend/app/coordinator/risk.py`):** Distinguishes **Severity** (impact weight `10–95`), **Confidence** (coverage `%`), and **Risk Score** (`0–100`):
  $$\text{Risk} = \min\left(100,\; \text{SeverityWeight} \times \left(0.55 + 0.45 \times \frac{\text{Confidence}}{100}\right) + (\text{DistinctAgents} - 1) \times 4.5\right)$$
- **Bounded Orchestrator (`backend/app/coordinator/orchestrator.py`):** Prevents uncontrolled agent cascades using **indicator validation**, **duplicate removal**, **risk-based triggering** (`medium`/`high`/`critical` only), **execution limits** (`MAX_FOLLOWUP_INDICATORS = 3`), **5s timeout**, and persisted **`AgentCommLog`** traces.

---

### Quick Viva / Presentation Q&A
1. **Is ERI Level 1, Level 2, or Level 3?**
   ERI targets **Level 2** — a functional investigation system accepting and analysing real `.eml` files, binary files, Zeek/network flows, and endpoint log batches with transparent correlation, rather than claiming Level 3 enterprise kernel-level EDR/packet-capture automation.
2. **Why not just use a Firewall or Antivirus?**
   Firewalls filter traffic and Antivirus blocks known malware; ERI sits **above** them as an **evidence correlation and investigation layer** to reconstruct multi-stage incidents across Email, File, Network, and Endpoint logs.
3. **Are ERI's risk and confidence scores ML-calibrated probabilities?**
   No — they are **deterministic, explainable heuristic scores** based on rule severity weights, evidence count, and multi-agent entity coverage, with every factor displayed to the analyst.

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
