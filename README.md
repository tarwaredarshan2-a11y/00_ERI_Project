# ERI — Evidence-Based Risk Intelligence

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-18.3-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](#team--license)

**ERI (Evidence-Based Risk Intelligence)** — A local, 4-agent cybersecurity triage and investigation platform that correlates **Email**, **File**, **Network**, and **Endpoint Log** evidence into explainable, risk-scored incident reports.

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
- **Organisation & Department Access Control:** PBKDF2-HMAC-SHA256 + HS256 JWT auth, password visibility toggle, email validation, and `/request-access` admin approval workflow.

---

## Tech Stack & Project Structure

| Layer | Technologies |
| --- | --- |
| **Backend API** | Python 3.11+, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2.0, SQLite (`eri.db`) / PostgreSQL |
| **Frontend UI** | React 18, TypeScript 5.6, Vite, Tailwind CSS, TanStack Query, React Flow (`@xyflow/react`), Recharts, Lucide Icons |
| **Optional Local LLM** | Ollama (`llama3.2`) for Network Agent tool-selection mode (`ERI_USE_OLLAMA=true`, falls back to deterministic mode) |
| **Testing** | Pytest, `httpx` (`ASGITransport`), `tsc -b` |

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
     $$R_b = 0.20S + 0.25U + 0.35C + 0.20A, \qquad R = \min(100, \operatorname{round}(R_b) + B)$$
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
  $$\text{Risk} = \min\left(100,\; \text{SeverityWeight} \times \left(0.55 + 0.45 \times \frac{\text{Confidence}}{100}\right) + (\text{DistinctAgents} - 1) \times 4.5\right)$$
- **Bounded Orchestrator (`backend/app/coordinator/orchestrator.py`):** Validates indicators, removes duplicates, gates on `medium`/`high`/`critical` risk, caps follow-ups at `MAX_FOLLOWUP_INDICATORS = 3`, enforces a `5.0s` timeout, and persists `AgentCommLog`.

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

## Evaluation & Verification

| Check | Scope | Result | Notes |
| --- | --- | --- | --- |
| `pytest tests/test_core_logic.py -v` | Email auth distinction, Network 7-step loop, Risk Engine, Explainable Correlation, Bounded Orchestrator (`max=3`, dedup), Zeek adapter, Access Requests | **6/6 Passed (`2.19s`)** | Verified directly on Python 3.14 / SQLite |
| `npm run build` (`tsc -b && vite build`) | All 15 React/TypeScript pages & API types | **Passed (0 errors)** | Production bundle built in `frontend/dist/` |
| External Dataset Benchmarks | Precision / Recall / FPR on large public corpora | **Not yet benchmarked** | Planned for formal evaluation phase |

---

## ERI Positioning, Limitations & Roadmap

### How ERI Differs from Firewall & Antivirus
ERI does **not** replace a firewall or antivirus—it consumes their outputs alongside email and endpoint logs as an **investigation and cross-source correlation layer**:

| Capability | Firewall | Antivirus | SIEM / XDR | ERI's Role |
| --- | --- | --- | --- | --- |
| Network traffic filtering | Yes | Limited | Monitoring | Analyse network evidence |
| Malware prevention | Limited | Yes | Integrations | Static file triage (no execution) |
| Cross-source correlation | Limited | Limited | Yes | **Core functionality** |
| Observed vs. Inferred graph | No | No | Some | **Core functionality** |

### Honest Limitations (Level 2 Scope)
- **Post-event triage, not inline blocking:** ERI analyses submitted `.eml`/files, drop-folder items, and Zeek/log batches; it does not install kernel-level EDR or inline firewall drivers.
- **Offline Email Auth:** `Authentication-Results` values are parsed as *reported* by upstream MTAs; live DNS/DKIM cryptographic verification is not performed offline.
- **Simulated Network Threat Intel:** `check_ip_reputation` uses a local watchlist; `analyze_pcap` summarises supplied flow metadata rather than deep-packet PCAP parsing.

### Roadmap
- Live DNS SPF/DKIM/DMARC cryptographic verification.
- Real-time Zeek daemon & Sysmon/Windows Event Log streaming collectors.
- Formal benchmark evaluation on labelled phishing/intrusion datasets.

---

## Team & License

| Team Member | Assigned Module |
| --- | --- |
| **Darshan Tarware** | File Security Agent (`file_agent`) & Full-Stack ERI Integration |
| **Team Member 2** | Email Security Agent (`email_agent` — 3-pillar 4-module scoring) |
| **Team Member 3** | Network Security Agent (`network_agent` — 7-step loop & 9 tools) |
| **Team Member 4** | Endpoint Log Analysis Agent (`log_agent` — Sigma lineage & auth rules) |

Licensed under the **MIT License**.
