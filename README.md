# ERI — Evidence-Based Risk Intelligence

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-18.3-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](#scope-safety--limitations)

**ERI (Evidence-Based Risk Intelligence)** — A local, 4-agent cybersecurity triage and investigation platform that correlates **Email**, **File**, **Network**, and **Endpoint Log** evidence into explainable, risk-scored incident reports.

> **Presentation, Viva & Release Docs:**  
> - [DEMO_AND_PRESENTATION_STEPS.md](DEMO_AND_PRESENTATION_STEPS.md) — Step-by-step live demo & speaker script  
> - [VIVA_AND_PRESENTATION_GUIDE.md](VIVA_AND_PRESENTATION_GUIDE.md) — Technical deep-dive & viva Q&A  
> - [docs/ERI_FINAL_ARCHITECTURE.md](docs/ERI_FINAL_ARCHITECTURE.md) · [docs/ERI_FEATURE_INVENTORY.md](docs/ERI_FEATURE_INVENTORY.md) · [docs/ERI_DEMO_RUNBOOK.md](docs/ERI_DEMO_RUNBOOK.md) · [docs/ERI_KNOWN_LIMITATIONS.md](docs/ERI_KNOWN_LIMITATIONS.md) · [docs/ERI_RELEASE_CHECKLIST.md](docs/ERI_RELEASE_CHECKLIST.md)  
> - [docs/OPERATIONAL_MODEL.md](docs/OPERATIONAL_MODEL.md) · [docs/LIVE_DATA_IMPLEMENTATION_REPORT.md](docs/LIVE_DATA_IMPLEMENTATION_REPORT.md)

---

## Quick Start — How to Run ERI (3 Easy Steps)

### 1. First-Time Setup (Run Once)
```powershell
# 1. Create environment config
Copy-Item .env.example .env

# 2. Install Backend dependencies
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1        # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cd ..

# 3. Install Frontend dependencies
cd frontend
npm install
cd ..
```

### 2. Start ERI (Every Time)
**Windows One-Command Launch:**
```powershell
.\start_eri.ps1
```
**Or Manual 2-Terminal Launch (Windows / Linux / macOS):**
- **Terminal 1 (Backend):** `cd backend; .\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000`
- **Terminal 2 (Frontend):** `cd frontend; npm run dev`

### 3. Open & Sign In
- **Dashboard:** `http://localhost:5173`
- **Swagger API Docs:** `http://127.0.0.1:8000/docs`
- **Admin Login:** `admin@eri-sec.local` / `ERI-Admin-2026!`
- **Analyst Login:** `analyst@eri-sec.local` / `ERI-Analyst-2026!`
- **Operating Mode:** Runs in **Live Mode** by default (`0` pre-seeded fake incidents; automatically monitors new files in your **`Downloads` folder**, `ERI-Monitored/`, `collector_inbox/`, `netstat`/DNS, Windows Event Logs, and optional IMAP every **10 seconds**, or click **Load Scenario Replay (Demo)** on the Dashboard for a pre-loaded walkthrough).
- **Run All Tests (`31/31`):** `cd backend; .\.venv\Scripts\pytest.exe tests/test_core_logic.py tests/test_evaluation_metrics.py tests/test_soc_orchestration.py tests/test_coordinated_intelligence.py tests/test_live_collectors.py tests/test_real_world_situations.py -v`

---

## Why Multi-Agent & Local?

| Approach | Limitation | How ERI Solves It |
| --- | --- | --- |
| **Single-Tool / Deterministic Only** | Isolated alerts per domain; misses multi-stage chains across email, files, network, and host logs. | Combines 4 specialist analyzers with cross-domain entity correlation and optional local LLM (`llama3.2`) investigation. |
| **Single Monolithic LLM** | Context-window overflow, hallucinated verdicts, and no structured provenance on consumer hardware. | Splits telemetry into 4 specialist agents emitting strict Pydantic `FindingSchema` contracts before Coordinator correlation. |
| **Cloud AI SOC Tools** | High enterprise cost and privacy risk from uploading internal emails, files, and endpoint logs to external APIs. | Runs 100% locally (FastAPI + SQLite + optional local Ollama), keeping all telemetry on-premise. |

---

## Visual Architecture & Working Sequence

ERI processes threats in their natural attack-to-endpoint sequence (**1. Email → 2. File → 3. Network → 4. Endpoint Log**), unified by the **ERI Coordinator**:

```mermaid
flowchart TD
    IN["Real-World Telemetry (.eml, Files, Zeek/Network Flows, Endpoint Logs)"] --> A1

    subgraph Agents["Specialist Agents (Sequential & Coordinated)"]
        A1["1. Email Security Agent<br/>(3-Pillar: Sender, URL, Content, Attachment)"]
        A2["2. File Security Agent<br/>(Quarantine, SHA-256, Magic Bytes, YARA-style)"]
        A3["3. Network Security Agent<br/>(7-Step Investigation Loop, 9 Tools, MITRE)"]
        A4["4. Endpoint Log Agent<br/>(Sigma Process Lineage & Auth Sequences)"]
    end

    A1 -->|"Attachments & URLs"| A2
    A1 -->|"Extracted Domains (Bounded <=3)"| A3
    A2 -->|"Embedded URLs / Hashes"| A3
    A3 -->|"Host Corroboration"| COORD["ERI Central Coordinator<br/>(24h Entity Correlation & Bounded Orchestrator)"]
    A4 --> COORD

    COORD --> RISK["Transparent Risk Engine<br/>(Severity != Confidence != Risk)"]
    COORD --> GRAPH["Investigation Graph<br/>(Observed vs. Inferred Links)"]
    RISK --> UI["ERI React Dashboard & Markdown/CSV Reports"]
    GRAPH --> UI
```

---

## Problem Statement & Key Features

Modern cyber incidents span multiple channels—an email delivers a malicious attachment or phishing link, the host contacts a C2 domain, and an endpoint process executes—yet standalone tools only emit isolated alerts. **ERI** solves this by functioning as an **explainable evidence-correlation and investigation layer** above firewalls and antivirus tools.

### Key Implemented Features

- **Sequential 4-Agent Triage Pipeline:** Analyses `.eml`/email payloads (4-module weighted scoring), binary files (SHA-256 + magic-byte + YARA-style regexes), network flows (bounded 7-step investigation loop with 9 tools), and endpoint logs (Sigma-style process lineage & temporal auth sequences).
- **Evidence Provenance:** Every finding carries `finding_id`, `evidence_id`, `source_id`, `method`, `hash_ref`, `raw_excerpt`, and explicit `limitations`.
- **Explainable Correlation & Investigation Graph:** Links findings across shared `domain`, `file_hash`, `user`, `ip`, and `device` entities within 24 hours, distinguishing **observed** (solid) from **inferred** (dashed) relationships.
- **Transparent Risk Assessment:** Separates **Severity** (impact), **Confidence** (coverage %), and **Risk Score** (`0–100`) with a visible formula breakdown.
- **Bounded Agent Orchestration:** Enforces indicator validation, duplicate removal, risk-based triggering (`medium`/`high`/`critical` only), `MAX_FOLLOWUP_INDICATORS = 3`, a `5.0s` timeout, and persisted `AgentCommLog` traces.
- **Organisation & Department Access Control:** PBKDF2-HMAC-SHA256 + HS256 JWT auth, password visibility toggle, email validation, **6-digit Email OTP verification** (via SMTP or local dev preview), **Admin Email Allowlist Invites**, and `/request-access` + `/users-devices` access approval/revocation.

---

## Tech Stack & Project Structure

| Layer                        | Technologies                                                                                                            |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| **Backend API**        | Python 3.11+, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2.0, SQLite (`eri.db`) / PostgreSQL                           |
| **Frontend UI**        | React 18, TypeScript 5.6, Vite, Tailwind CSS, TanStack Query, React Flow (`@xyflow/react`), Recharts, Lucide Icons    |
| **Optional Local LLM** | Ollama (`llama3.2`) for Network Agent tool-selection mode (`ERI_USE_OLLAMA=true`, falls back to deterministic mode) |
| **Testing**            | Pytest, `httpx` (`ASGITransport`), `tsc -b`                                                                       |

```text
00_ERI_Project/
├── .env.example                    # Environment variable template
├── start_eri.ps1                   # One-command Windows launcher (Backend + Frontend)
├── backend/
│   ├── requirements.txt
│   ├── app/
│   │   ├── main.py                 # FastAPI entrypoint & SQLite auto-seeder
│   │   ├── agents/
│   │   │   ├── email_agent/        # 1. Email Security Agent (3-pillar 4-module scoring)
│   │   │   ├── file_agent/         # 2. File Security Agent (quarantine, magic bytes, YARA)
│   │   │   ├── network_agent/      # 3. Network Security Agent (7-step loop + 9 tools)
│   │   │   └── log_agent/          # 4. Endpoint Log Agent (Sigma lineage & auth rules)
│   │   ├── coordinator/
│   │   │   ├── correlation.py      # 24h entity correlation & observed/inferred graph
│   │   │   ├── risk.py             # Transparent Severity / Confidence / Risk Engine
│   │   │   └── orchestrator.py     # Bounded multi-agent pipeline & AgentCommLog
│   │   ├── collectors/
│   │   │   └── local_collectors.py # Level 2 drop-folder scanner & Zeek TSV adapter
│   │   ├── api/routes/             # Auth, Overview, Incidents, Agents, Evidence, Admin
│   │   ├── models/db_models.py     # SQLAlchemy ORM models
│   │   └── schemas/                # Shared FindingSchema, Incident, Auth schemas
│   └── tests/
│       ├── test_core_logic.py      # Direct synchronous verification suite (6 tests)
│       └── test_eri.py             # End-to-end ASGI HTTP test suite
└── frontend/
    └── src/
        ├── pages/                  # 15 pages (Overview, Incidents, 4 Agents, Graph, Login, RequestAccess)
        ├── components/             # Layout & UI primitives
        └── services/api.ts         # API client & JWT token handling
```

---

## Detailed Working Sequence (Agents 1–4 + Coordinator)

All four specialist agents emit the **same normalised `FindingSchema`** (`backend/app/schemas/finding.py`) so the Coordinator can correlate them seamlessly.

### 1. Email Security Agent (`backend/app/agents/email_agent/analyzer.py`)

- **Role in Sequence:** First line of triage—inspects incoming `.eml` files or email fields before links are clicked or attachments are opened.
- **Theoretical Basis:** RFC 5322 (Message Format), RFC 2045 (MIME), RFC 7208/6376/7489 (SPF/DKIM/DMARC concepts), lexical URL analysis, and social-engineering heuristics.
- **Three-Pillar Pipeline (`Perception → Decision → Action`):**
  1. **Perception:** Extracts `From`, `To`, `Reply-To`, `Subject`, `Body`, `Authentication-Results`, `DKIM-Signature` presence, URLs, and attachments.
  2. **Four Independent Scoring Modules (`0–100` each):**

     - **Sender (`S`):** Invalid format (+30), suspicious keywords (+25), `>=2` hyphens (+15), domain > 30 chars (+10), `Reply-To` mismatch (+20), plus reported `SPF` (+15) / `DKIM` (+25) / `DMARC` (+25) failures.
     - **URL (`U`):** HTTP (+15), phishing keywords (+15), `>=2` hyphens (+15), IPv4 host (+25), URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, `is.gd`, `ow.ly`) (+20), `@` obfuscation (+20).
     - **Content (`C`):** Credential requests (+30), urgency (+20), threats (+20), financial requests (+20), verification requests (+15).
     - **Attachment (`A`):** Executables (`.exe`, `.ps1`, `.vbs`, etc.) (+60), macro-enabled Office (`.docm`, `.xlsm`, `.pptm`) (+40), archives (+20), double extensions (+30), suspicious filename keywords (+10).
  3. **Decision & Safeguard:**

     $$
     R_b = 0.20S + 0.25U + 0.35C + 0.20A, \qquad R = \min(100, \operatorname{round}(R_b) + B)
     $$

     where $B \in \{0, 5, 15, 25\}$ for `0 / 1 / 2 / 3+` critical indicators. If `A >= 60`, $R$ is floored at `65` (`High` / `QUARANTINE`) so low text scores cannot dilute a dangerous executable attachment.
  4. **Auth Distinction:** Separates **header-reported** `Authentication-Results` (`reported_auth_results`) from **offline/unverified** live DNS/cryptographic checks (`independent_verification`).

### 2. File Security Agent (`backend/app/agents/file_agent/analyzer.py`)

- **Role in Sequence:** Second stage—safely inspects attachments or downloaded files in static quarantine without executing them.
- **Theoretical Basis:** Static malware triage, cryptographic hashing (SHA-256), magic-byte vs. extension verification, and YARA-style pattern matching.
- **Pipeline:**
  1. Quarantines bytes under `QUARANTINE_DIR` and computes **SHA-256** (`hash_ref`).
  2. Validates magic bytes (`%PDF-`, `PK\x03\x04`, `MZ`, `\x7fELF`, PNG/JPEG) against filename extension to detect spoofing.
  3. Scans with YARA-style rules (`EICAR_Test_Signature`, `PDF_Embedded_JavaScript`, `Office_Macro_AutoExec`, `Suspicious_PowerShell_Payload`, `Credential_Form_Action`).
  4. Inspects `.zip` member names and extracts embedded `http(s)://` URLs/domains for downstream Network correlation.

### 3. Network Security Agent (`backend/app/agents/network_agent/analyzer.py`)

- **Role in Sequence:** Third stage—investigates domains, IPs, C2 beaconing, and reconnaissance triggered by suspicious emails/files or ingested via Zeek/flow JSON.
- **Theoretical Basis:** Shannon entropy ($H > 3.8$) for DGA/DNS tunneling detection, periodic beacon jitter analysis, and MITRE ATT&CK (`T1046`, `T1071.001`, `T1041`).
- **Bounded 7-Step Investigation Loop (`MAX_STEPS = 7`):**
  `Perception → Decision → Action → Observation → Reassessment → Finalize`
  - **9 Registered Tools:** `analyze_pcap`, `detect_beaconing`, `check_ip_reputation`, `find_related_hosts`, `analyze_ports`, `analyze_dns`, `search_network_logs`, `request_log_agent_investigation`, `get_mitre_context`.
  - Runs deterministically offline by default, or uses **Ollama (`llama3.2`)** when `ERI_USE_OLLAMA=true`.

### 4. Endpoint Log Analysis Agent (`backend/app/agents/log_agent/analyzer.py`)

- **Role in Sequence:** Fourth stage—corroborates whether network/email/file indicators resulted in malicious execution or authentication abuse on an endpoint.
- **Theoretical Basis:** Sigma-style process-lineage rules and temporal authentication sequence analysis.
- **Detection Rules:**
  - Office/PDF child processes (`winword.exe`, `excel.exe`, `outlook.exe`, `acrord32.exe` → `powershell.exe`, `cmd.exe`, `wscript.exe`, `mshta.exe`).
  - Obfuscated PowerShell (`-enc`, `-EncodedCommand`, `FromBase64String`) and privilege escalation (`sudo`, `SeDebugPrivilege`, `net localgroup administrators`).
  - Temporal auth sequences (`>=3` failed logins followed by success, or `>=5` repeated failures).

### 5. Central Coordinator, Risk Engine & Bounded Orchestrator

- **Entity Correlation (`backend/app/coordinator/correlation.py`):** Groups findings sharing `domain`, `file_hash`, `user`, `ip`, or `device` within a 24-hour window, classifying links as **`observed`** or **`inferred`**.
- **Transparent Risk Formula (`backend/app/coordinator/risk.py`):**
  $$
  \text{Risk} = \min\left(100,\; \text{SeverityWeight} \times \left(0.55 + 0.45 \times \frac{\text{Confidence}}{100}\right) + (\text{DistinctAgents} - 1) \times 4.5\right)
  $$
- **Bounded Orchestrator (`backend/app/coordinator/orchestrator.py`):** Validates indicators, removes duplicates, gates on `medium`/`high`/`critical` risk, caps follow-ups at `MAX_FOLLOWUP_INDICATORS = 3`, enforces a `5.0s` timeout, and persists `AgentCommLog`.

---

## Inter-Agent Contract (`FindingSchema`)

Every specialist agent returns a Pydantic-validated `FindingSchema` payload (`backend/app/schemas/finding.py`). Any finding without a concrete `finding_id`, `evidence_id`, `method`, and `limitations` is rejected before correlation:

```json
{
  "finding_id": "F-205A1B",
  "evidence_id": "EVID-9C41D2",
  "agent_name": "file_security",
  "organisation_id": "ORG-001",
  "source_id": "SRC-FILE-UPLOAD",
  "finding_type": "malicious_file_indicator",
  "severity": "high",
  "confidence": "high",
  "confidence_method": "magic_byte_and_yara_pattern_rules",
  "title": "File analysis: invoice.pdf",
  "summary": "Magic-byte mismatch (MZ executable disguised as .pdf); Embedded URL extracted",
  "entities": {
    "file": "invoice.pdf",
    "file_hash": "a94f8e...",
    "domain": "evil-correlate-test.xyz",
    "ip": "185.220.101.7",
    "device": "PC-FIN-04"
  },
  "limitations": ["Static analysis only; file not executed in dynamic sandbox"],
  "method": "static_quarantine_sha256_magic_yara_url",
  "hash_ref": "a94f8e..."
}
```

---

## Edge-Case & Fault-Tolerance Matrix

| Scenario | System Behavior |
| --- | --- |
| **Non-email attack (e.g., USB drop / local file)** | Email Agent is not required; File, Network, and Endpoint Log agents correlate independently via `file_hash`, `domain`, `ip`, and `device`. |
| **Uncontrolled cascade (e.g., email with 30 URLs)** | Bounded Orchestrator (`orchestrator.py`) validates domains, deduplicates, gates on `medium`/`high`/`critical` risk, caps follow-ups at `MAX_FOLLOWUP_INDICATORS = 3`, and enforces a `5.0s` timeout. |
| **Agents disagree (e.g., File: low, Network: high)** | Risk Engine (`risk.py`) avoids naive averaging—it preserves the highest observed `severity_weight` and scales by `confidence_factor` + multi-agent corroboration bonus. |
| **Ollama LLM unavailable or slow** | Network Agent automatically falls back to deterministic 7-step tool execution so investigations never stall. |
| **Untrusted payload / prompt injection in email** | Treated strictly as untrusted text/bytes; Pydantic enforces output structure and no shell/code execution is ever triggered from email or file content. |

---

## Complete 17-Page Dashboard & Feature Guide

Every page in the React + TypeScript frontend (`frontend/src/pages/`) is backed by authenticated FastAPI endpoints and live SQLite/PostgreSQL persistence:

| # | Route | Page | Detailed Features & Backend Integration |
| --- | --- | --- | --- |
| 1 | `/login` | **Login** (`Login.tsx`) | Client + server regex email validation, **Show/Hide Password** toggle (`Eye`/`EyeOff`), PBKDF2 + HS256 JWT authentication (`POST /api/auth/login`), clear `403` feedback for pending/rejected access requests, and link to `/request-access`. |
| 2 | `/request-access` | **Request Access** (`RequestAccess.tsx`) | Two modes: **Join Existing Organisation** (lists orgs via `GET /api/auth/organisations`) or **Create New Organisation/Department** (`POST /api/auth/request-access`). Includes **6-digit Email OTP Verification** (`POST /api/auth/verify-otp`) via SMTP or honest `local_dev_preview` mode. |
| 3 | `/` | **Dashboard** (`Overview.tsx`) | Live `System status: Monitoring`, backend KPIs, **Security Activity** chart (`24h`/`7d`/`30d`), **Agent Health**, **Recent Incidents**, **Live Event Stream** (`/api/evidence`), and on-demand **Load Scenario Replay (Demo)** (`POST /api/replay/load`). |
| 4 | `/investigations` | **Investigations** (`InvestigationWorkspace.tsx`) | Dynamic Mini-SOC workspace (`GET /api/investigations`, `POST /api/investigations`, `POST /api/investigations/{id}/events`, `POST /api/investigations/{id}/cancel`) showing lifecycle status, pending/completed/failed tasks, agent proposals & orchestrator validation decisions, missing telemetry, and conflicting findings. |
| 5 | `/agent-network` | **Agent Network** (`AgentNetwork.tsx`) | 4-Stage Live Pipeline Cards + Interactive Cyber Situation Graph (`@xyflow/react`, solid observed vs. dashed inferred) + 5-Axis Risk Radar + Investigation Swimlane Timeline. |
| 5 | `/incidents` | **Incidents List** (`Incidents.tsx`) | Searchable, filterable incident queue (`q`, `severity`, `status`, `agent`) scoped by `organisation_id` (`GET /api/incidents`), showing Risk Score, Coverage Confidence, affected entity, and involved agents. |
| 5 | `/incidents/:id` | **Incident Investigation** (`IncidentDetails.tsx`) | **Transparent Risk Assessment** card (`Severity` vs `Confidence` vs `Risk Score` + formula), **Why Events Are Connected** (`observed` vs `inferred`), **AI-Assisted Summary** (What/Why/Assets/Confirmed/Uncertain), **4-Agent Evidence Tabs**, clickable **Timeline**, **Human-in-the-Loop Action Approval** (`PATCH /api/incidents/{id}`), and **Markdown Report Export** (`GET /api/incidents/{id}/export`). |
| 6 | `/agents/email` | **Email Security** (`EmailSecurity.tsx`) | Upload `.eml` or submit email fields (`POST /api/agents/email/analyze`). Displays `Sender`, `URL`, `Content`, and `Attachment` component scores (`0–100`), Weighted Risk Score, `ALLOW`/`WARN`/`QUARANTINE` verdict, automatic Email→File attachment scan results, and explicit **reported vs. unverified DNS** auth notice. |
| 7 | `/agents/file` | **File Security** (`FileSecurity.tsx`) | Upload binary/document samples (`POST /api/agents/file/analyze`). Quarantines with UUID filename (never executed), computes **SHA-256**, checks magic-byte vs. extension mismatch, runs YARA-style rules + `50 MB` zip-bomb check, and extracts embedded URLs. |
| 8 | `/agents/network` | **Network Security** (`NetworkSecurity.tsx`) | Ingest JSON flow/DNS events (`POST /api/agents/network/analyze`). Displays the **7-Step Autonomous Investigation Trace** across 9 tools, MITRE ATT&CK context (`T1046`, `T1071.001`, `T1041`), and deterministic vs. optional Ollama (`llama3.2`) mode. |
| 9 | `/agents/log` | **Log Analysis** (`LogAnalysis.tsx`) | Ingest endpoint process/auth JSON logs (`POST /api/agents/log/analyze`). Detects Office/PDF child processes, obfuscated PowerShell, privilege escalation, and temporal failed-then-success auth sequences. |
| 10 | `/agents/manage` | **Agent Management** (`AgentManagement.tsx`) | Live agent health cards (`GET /api/agents`), **Bounded Agent Communication & Orchestration Trace** (`POST /api/agents/orchestrate` + `GET /api/agents/comm-logs`), and **Level 2 Autonomous Telemetry Collectors** (`IMAP`, `ERI-Monitored` + `collector_inbox/`, `netstat`, `WinEvent`) with **"Run All Live Collectors Now"** (`POST /api/agents/collectors/run-all`). |
| 11 | `/correlations` | **Correlation Explorer** (`CorrelationExplorer.tsx`) | Interactive React Flow entity graph (`GET /api/correlation-graph`, org-isolated) distinguishing **observed** (solid blue) vs. **inferred** (dashed amber) links, node metadata inspector, and **Relationship Provenance** list. |
| 12 | `/reports` | **Reports & Analytics** (`Reports.tsx`) | Live incident/finding totals, severity & status distribution charts, per-agent finding counts (`GET /api/reports`), and one-click **CSV Export** (`GET /api/reports/export.csv`). |
| 13 | `/integrations` | **Integrations** (`Integrations.tsx`) | Lists configured data sources and connector permissions (`GET /api/integrations`) with status toggles (`POST /api/integrations/{id}/toggle`). *(Note: connector toggles update DB state; active Level 2 collection is handled by `local_collectors.py` and `eri_collector.py`.)* |
| 14 | `/users-devices` | **Users & Devices** (`UsersDevices.tsx`) | Admin **Allowed Email Invites** (`POST/DELETE /api/auth/invites`), **Pending Access Requests** with OTP verification badge & Approve/Reject (`POST /api/auth/access-requests/{id}/decision`), **Organisational Users** with **Revoke/Restore** website access (`PATCH /api/auth/users/{id}/access`), and **Monitored Endpoints** inventory (`GET /api/devices`). |
| 15 | `/settings` | **System Settings** (`Settings.tsx`) | Manage organisation name, domain, evidence retention days, human-approval requirement, max upload size (`MB`), and critical-alert notifications (`GET/PATCH /api/settings`). |

---

## Prerequisites & Copy-Paste Installation

- **OS:** Windows 10/11, Linux, or macOS
- **Python:** `3.11+` (verified on Python `3.14`)
- **Node.js & npm:** Node `18+` / npm `9+` (verified on Node `v24.18.0`, npm `11.16.0`)
- **Database:** Built-in SQLite (`backend/eri.db`) out of the box (PostgreSQL optional via `DATABASE_URL`)

### Option A — One-Command Launch (Windows PowerShell)

```powershell
Copy-Item .env.example .env
.\start_eri.ps1
```

### Option B — Manual Setup (Fresh Machine)

```powershell
# 1. Environment config
Copy-Item .env.example .env

# 2. Backend (Terminal 1)
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1      # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

# 3. Frontend (Terminal 2)
cd frontend
npm install
npm run dev
```

- **Dashboard:** `http://localhost:5173` (Sign in at `/login` or request access at `/request-access`)
- **API Docs (Swagger):** `http://127.0.0.1:8000/docs`
- **Seeded Accounts:** `admin@eri-sec.local` / `ERI-Admin-2026!` (Admin) · `analyst@eri-sec.local` / `ERI-Analyst-2026!` (Analyst)

---

## Usage & Sample Output

### Run Bounded Multi-Agent Orchestration via API

```powershell
$token = (Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/auth/login" `
  -ContentType "application/json" `
  -Body '{"email":"admin@eri-sec.local","password":"ERI-Admin-2026!"}').access_token

Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/agents/orchestrate" `
  -Headers @{ Authorization = "Bearer $token" } `
  -ContentType "application/json" `
  -Body '{"sender":"billing@spoofed-vendor.xyz","recipient":"finance@acme-sme.local","subject":"URGENT wire transfer","body":"Verify at https://evil-test.xyz/login","auth_results_header":"spf=fail dkim=fail dmarc=fail"}'
```

### Sample JSON Verdict (Excerpt)

```json
{
  "orchestration_id": "ORCH-A1B2C3",
  "incident_id": "INC-2026-F4D",
  "primary_finding": {
    "finding_id": "E-90A1B2",
    "agent_name": "email_security",
    "severity": "high",
    "method": "perception_decision_action_4module_weighted"
  },
  "guardrails": {
    "max_followup_indicators": 3,
    "timeout_seconds": 5.0,
    "risk_gate_triggered": true,
    "unique_valid_domains": 1
  }
}
```

---

## Evaluation & Benchmarks

- **Verified Environment:** Windows 11, Python `3.14`, Node `v24.18.0`, SQLite (`eri.db`), optional local Ollama (`llama3.2`).
- **Safe Test Payloads:** Synthetic `.eml` phishing/BEC samples, static PDF/EICAR test payloads, Zeek-style TSV/JSON flow records, and Sigma-style PowerShell/auth log batches.

| Check / Module | Scope | Result | Notes |
| --- | --- | --- | --- |
| `pytest tests/test_core_logic.py tests/test_evaluation_metrics.py tests/test_soc_orchestration.py tests/test_coordinated_intelligence.py tests/test_live_collectors.py tests/test_real_world_situations.py -v` | Core engines, OTP/Invites, Live Collectors, Dynamic Orchestration, USB/Auth/Normal Situations, Offline Buffering, Cancellation, Restart Persistence + 18-case labeled benchmark | **31/31 Passed** | Synthetic labeled suite: Precision `1.0`, Recall `1.0`, F1 `1.0` across all 4 agents |
| `npm run build` (`tsc -b && vite build`) | All 17 React/TypeScript pages (incl. `/investigations` & `/agent-network`) | **Passed (0 errors)** | Production bundle built in `frontend/dist/` |
| Standalone Endpoint Collector (`backend/collector/eri_collector.py`) | HTTP/HTTPS heartbeat + buffered host telemetry (`--once`) | **Implemented & Tested** | Never touches SQLite directly; buffers offline in `collector_buffer.json` |
| External Dataset Benchmarks | Large public corpora (SpamAssassin, CIC-IDS2018, Atomic Red Team) | **Planned / TBD** | Next phase after synthetic suite |

---

## Scope, Safety & Limitations

- **No Live Malware Execution:** File Agent performs strictly static inspection (SHA-256, magic bytes, YARA-style regexes, ZIP listing) inside `QUARANTINE_DIR`.
- **Human-in-the-Loop Actions:** Agents never auto-delete files or block IPs; recommended actions require analyst approval in the UI.
- **Post-Event Triage (Level 2 Scope):** Designed for triage, drop-folder scanning, and Zeek/log batch correlation—not inline kernel-level firewalling or EDR blocking.
- **Offline Email Auth & Simulated Network Watchlist:** `Authentication-Results` values are parsed as *reported* by upstream MTAs (live DNS/DKIM verification is not performed offline), and `check_ip_reputation` uses a local simulated watchlist.

### How ERI Differs from Firewall & Antivirus
| Capability | Firewall | Antivirus | SIEM / XDR | ERI's Role |
| --- | --- | --- | --- | --- |
| Network traffic filtering | Yes | Limited | Monitoring | Analyse network evidence |
| Malware prevention | Limited | Yes | Integrations | Static file triage (no execution) |
| Cross-source correlation | Limited | Limited | Yes | **Core functionality** |
| Observed vs. Inferred graph | No | No | Some | **Core functionality** |

### Implementation Status Matrix & 7-Phase Roadmap

| Component | Status | Notes |
| --- | --- | --- |
| Core Backend, Auth, Email OTP & Admin Invites | **Implemented & Tested** | `auth.py`, `security.py`, `test_core_logic.py` (7/7 passing) |
| Email Security Agent (3-pillar, 4-module scoring) | **Implemented & Tested** | Reported vs. independent auth distinction |
| File Security Agent (Quarantine, SHA-256, Magic, YARA) | **Implemented** | Missing PyMuPDF, oletools, zip-bomb depth limits |
| Network Security Agent (7-step loop, 9 tools) | **Implemented & Tested** | Deterministic + optional Ollama `llama3.2` |
| Log Analysis Agent (Sigma lineage & auth rules) | **Implemented** | Ingests JSON batches; native Sysmon/WinEvent planned |
| Coordinator, Risk Engine & Bounded Orchestrator | **Implemented & Tested** | 24h entity correlation, `MAX_FOLLOWUP_INDICATORS = 3` |
| Level 2 Autonomous Collectors (IMAP Poller, `ERI-Monitored` + `collector_inbox`, Netstat, WinEvent, Zeek) | **Implemented & Tested** | Stable-file check, SHA-256 dedup, automatic Email→File attachment handoff |
| Multi-Tenant Graph Isolation & Replay Mode Tag | **Implemented (Graph)** / **Planned (Replay)** | `/api/correlation-graph` now scoped by `organisation_id`; zip-bomb 50MB limit added |
| Standalone Endpoint Collector (`eri_collector.py`) | **Implemented & Tested** | HTTP heartbeat, buffered host telemetry, `--once` CLI mode |
| Full Sysmon/ETW/eBPF & Scapy PCAP | **Planned (Level 3)** | Level 2 prototype uses `netstat` + accessible Windows Event Logs |
| Inline Packet Blocking / Kernel EDR Driver | **Out of Scope (Level 3)** | ERI is a Level 2 post-event triage & correlation layer |

- **Phase 2 (Unified Backend & Contracts):** Enforce `organisation_id` filter on `/api/correlation-graph`, add `EventSchema`, `mode` (`live`/`replay`), and `networks`/`data_usage` tables.
- **Phase 3–4 (Agents & Coordinator):** Email attachment SHA-256 handoff to File Agent, archive decompression-bomb limits, Scapy PCAP upload, and cross-channel file-movement correlation.
- **Phase 5–7 (Collector, UI & Benchmarks):** Standalone Windows Endpoint Collector (`eri_collector.py`), Network Management & File Activity UI pages, and formal dataset benchmarking.

---

## Viva & Architecture FAQ

<details>
<summary><b>1. If Email Agent checks attachments, why do we need a File Agent?</b></summary>
Email Agent inspects attachment filenames, extensions, and social-engineering context. File Agent performs deep static inspection (SHA-256 hashing, magic-byte vs. extension verification, YARA-style pattern matching, ZIP inspection, and embedded URL extraction) and also handles non-email files (e.g., drop-folder or direct uploads).
</details>

<details>
<summary><b>2. If a firewall or antivirus already exists, what does ERI add?</b></summary>
Firewalls enforce network filtering rules and Antivirus blocks known malware on endpoints. ERI sits above them as an explainable, cross-source investigation and correlation layer that connects email, file, network, and endpoint log evidence into one traceable incident report.
</details>

<details>
<summary><b>3. How does ERI prevent one suspicious email from triggering uncontrolled agent loops?</b></summary>
The Bounded Orchestrator (`backend/app/coordinator/orchestrator.py`) validates extracted domains, removes duplicates, gates downstream triggers on `medium`/`high`/`critical` findings only, caps follow-up checks at `MAX_FOLLOWUP_INDICATORS = 3`, enforces a `5.0s` timeout, and logs every decision in `AgentCommLog`.
</details>

<details>
<summary><b>4. Are ERI's risk and confidence scores ML-calibrated probabilities?</b></summary>
No. They are deterministic, transparent heuristic scores (`SeverityWeight * ConfidenceFactor + MultiAgentBonus`) with every factor and formula displayed to the analyst in the UI.
</details>

---

Licensed under the **MIT License**.
