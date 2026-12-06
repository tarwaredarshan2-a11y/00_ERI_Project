# ERI — Viva & Final Presentation Guide

**Project:** ERI (Evidence-Based Risk Intelligence)  
**Purpose:** A complete walkthrough of ERI's architecture, how to run it, all 4 specialist agents, the Central Coordinator, end-to-end attack correlation workflow, and viva Q&A for the final presentation.

---

## 0. How to Run ERI (Quick Commands)

```powershell
# First-time setup (if .venv / node_modules not installed yet)
Copy-Item -ErrorAction SilentlyContinue .env.example .env
cd backend; python -m venv .venv; .\.venv\Scripts\pip.exe install -r requirements.txt; cd ..
cd frontend; npm install; cd ..

# Launch Backend (port 8000) + Frontend (port 5173)
.\start_eri.ps1
```
- **Open:** `http://localhost:5173` (Admin: `admin@eri-sec.local` / `ERI-Admin-2026!`)
- **Run All 31 Tests:** `cd backend; .\.venv\Scripts\pytest.exe tests/test_core_logic.py tests/test_evaluation_metrics.py tests/test_soc_orchestration.py tests/test_coordinated_intelligence.py tests/test_live_collectors.py tests/test_real_world_situations.py -v`

---

## 1. The 60-Second Elevator Pitch

> "Firewalls block network traffic and Antivirus blocks known malware, but neither connects the dots across your inbox, files, network, and endpoint logs. **ERI** is a local-first, 4-agent cybersecurity investigation platform that analyses **Email**, **File**, **Network**, and **Endpoint Log** evidence, correlates shared indicators (`domain`, `file_hash`, `user`, `ip`, `device`), and produces an explainable, risk-scored incident graph with human-in-the-loop action approval."

---

## 2. Overall End-to-End Workflow (In Working Sequence)

```mermaid
sequenceDiagram
    autonumber
    participant User as Real-World Telemetry / Analyst
    participant Email as 1. Email Agent
    participant File as 2. File Agent
    participant Net as 3. Network Agent
    participant Log as 4. Endpoint Log Agent
    participant Coord as ERI Coordinator & Risk Engine
    participant UI as Analyst Dashboard

    User->>Email: Submit .eml / email fields
    Email-->>Coord: Finding E-* (Sender/URL/Content/Attachment scores)
    User->>File: Inspect attachment / file upload
    File-->>Coord: Finding F-* (SHA-256, Magic Bytes, YARA, URLs)
    Coord->>Net: Bounded follow-up (<=3 unique external domains, 5s timeout)
    Net-->>Coord: Finding N-* (7-step loop, 9 tools, MITRE ATT&CK)
    User->>Log: Ingest endpoint process/auth logs
    Log-->>Coord: Finding L-* (Sigma lineage, Encoded PS, Auth sequence)
    Coord->>Coord: 24h Entity Correlation (Observed vs. Inferred) + Risk Formula
    Coord->>UI: Correlated Incident + Investigation Graph + Action Approval
```

### How One Attack Connects Across All 4 Agents
1. **Stage 1 — Email (`email_security`):** Detects `spf=fail dkim=fail dmarc=fail`, urgency/wire-transfer language, extracts `https://evil-domain.xyz/login`, and **automatically extracts attachment bytes** for the File Agent.
2. **Stage 2 — File (`file_security`):** Automatically inspects the email attachment (or any file arriving in `ERI-Monitored/` / `collector_inbox/`), quarantines it safely, computes `SHA-256`, detects magic-byte mismatch or `/JavaScript` `/OpenAction`, checks `50 MB` zip-bomb limits, and extracts `evil-domain.xyz`.
3. **Stage 3 — Network (`network_security`):** Investigates `evil-domain.xyz` / C2 port `4444` / beaconing via its 7-step loop and attaches MITRE ATT&CK context (`T1071.001`, `T1046`).
4. **Stage 4 — Endpoint Log (`log_analysis`):** Detects `winword.exe -> powershell.exe -EncodedCommand ...` on `WS-ACME-09` for the same recipient user (or receives host events from `eri_collector.py`).
5. **Stage 5 — Coordinator (`correlation.py` & `risk.py`):** Matches shared entities (`domain`, `user`, `file_hash`, `ip`, `device`), builds the **Observed vs. Inferred** graph (strictly isolated per `organisation_id`), and computes **Severity**, **Confidence**, and **Risk Score**.

---

## 3. Agent-by-Agent Deep Dive

### Agent 1: Email Security Agent (`backend/app/agents/email_agent/analyzer.py`)
- **Architecture:** Three Pillars (`Perception → Decision → Action`) with 4 independent scoring modules (`0–100` each):
  - **Sender (`S`):** Invalid format (+30), suspicious keywords (+25), `>=2` hyphens (+15), domain > 30 chars (+10), `Reply-To` mismatch (+20), reported `SPF`/`DKIM`/`DMARC` failures (+15/+25/+25).
  - **URL (`U`):** HTTP (+15), suspicious keywords (+15), `>=2` hyphens (+15), IPv4 host (+25), URL shorteners (+20), `@` symbol (+20).
  - **Content (`C`):** Credential requests (+30), urgency (+20), threats (+20), financial requests (+20), verification (+15).
  - **Attachment (`A`):** Executables (+60), macro Office (`.docm/.xlsm/.pptm`) (+40), archives (+20), double extensions (+30), suspicious keywords (+10).
- **Decision Formula:**
  $$R_b = 0.20S + 0.25U + 0.35C + 0.20A, \qquad R = \min(100, \operatorname{round}(R_b) + B)$$
  with critical-indicator bonus $B \in \{0, 5, 15, 25\}$ and an **executable safeguard** (`A >= 60` floors $R$ at `65`).
- **Key Viva Point:** Header `Authentication-Results` values are **reported by the upstream MTA**, explicitly separated from `independent_verification` (`spf_dns_verified: false` in offline mode).

### Agent 2: File Security Agent (`backend/app/agents/file_agent/analyzer.py`)
- **Purpose:** Static triage without ever executing untrusted files.
- **Pipeline:** UUID-named quarantine (`QUARANTINE_DIR`) → **SHA-256** hash → magic-byte vs. extension validation (`%PDF-`, `PK\x03\x04`, `MZ`, `\x7fELF`) → YARA-style regex rules (`EICAR`, `PDF_Embedded_JavaScript`, `Office_Macro_AutoExec`, `Suspicious_PowerShell_Payload`) → `.zip` member listing → embedded URL extraction.
- **Key Viva Point:** Strictly static analysis; does not run dynamic sandboxing or replace kernel AV.

### Agent 3: Network Security Agent (`backend/app/agents/network_agent/analyzer.py`)
- **Architecture:** Bounded **7-Step Investigation Loop (`MAX_STEPS = 7`)**:
  `Perception → Decision → Action → Observation → Reassessment → Finalize`
- **9 Registered Tools:** `analyze_pcap`, `detect_beaconing`, `check_ip_reputation`, `find_related_hosts`, `analyze_ports`, `analyze_dns`, `search_network_logs`, `request_log_agent_investigation`, `get_mitre_context`.
- **Modes:** Deterministic offline mode by default; optional **Ollama (`llama3.2`)** when `ERI_USE_OLLAMA=true`.
- **Key Viva Point:** `analyze_pcap` summarises supplied flow metadata (not deep-packet PCAP parsing), `check_ip_reputation` uses a local simulated watchlist, and MITRE tags (`T1046`, `T1071.001`, `T1041`) are contextual aids.

### Agent 4: Endpoint Log Analysis Agent (`backend/app/agents/log_agent/analyzer.py`)
- **Purpose:** Host-level corroboration when email/file/network evidence alone cannot prove execution.
- **Rules:** Office/PDF child processes (`winword.exe -> powershell.exe`), obfuscated PowerShell (`-EncodedCommand`, `FromBase64String`), privilege escalation (`SeDebugPrivilege`, `net localgroup administrators`), and temporal auth sequences (`>=3` failures followed by success).
- **Key Viva Point:** Analyses ingested log batches; does not install a kernel EDR driver.

### Central Coordinator, Risk Engine & Bounded Orchestrator
- **Entity Correlation (`correlation.py`):** Connects findings within 24 hours on `domain`, `file_hash`, `user`, `ip`, `device` and classifies links as **`observed`** (exact match) or **`inferred`** (temporal proximity).
- **Risk Engine (`risk.py`):** Distinguishes **Severity** (impact weight), **Confidence** (coverage %), and **Risk Score**:
  $$\text{Risk} = \min\left(100,\; \text{SeverityWeight} \times \left(0.55 + 0.45 \times \frac{\text{Confidence}}{100}\right) + (\text{DistinctAgents} - 1) \times 4.5\right)$$
- **Bounded Orchestrator (`orchestrator.py`):** Enforces domain validation, deduplication, risk-gating (`medium`/`high`/`critical`), `MAX_FOLLOWUP_INDICATORS = 3`, `5.0s` timeout, and `AgentCommLog`.

---

## 4. Top Viva Questions & Ready Answers

1. **What is the difference between ERI, a Firewall, and Antivirus?**  
   Firewalls filter network traffic and Antivirus blocks known malware on endpoints. ERI sits **above** them as an **investigation and cross-source correlation layer** that links email, file, network, and endpoint evidence into one explainable incident.
2. **Is ERI Level 1 (demo), Level 2 (functional prototype), or Level 3 (enterprise)?**  
   ERI is **Level 2**: it genuinely parses `.eml` files, binary files, Zeek/network flows, and endpoint log batches and correlates them in SQLite, while honestly documenting that it is not a Level 3 kernel-level EDR or inline firewall.
3. **Why not use one big LLM prompt for everything?**  
   A single monolithic prompt overflows context, hallucinates claims, and cannot enforce strict provenance. ERI separates deterministic extractors into 4 agents emitting Pydantic `FindingSchema` contracts before correlation.
4. **How do you prevent one email with 30 URLs from causing an uncontrolled cascade?**  
   The Bounded Orchestrator validates domains, removes duplicates, skips low/informational emails, caps follow-ups at 3 indicators, enforces a 5-second timeout, and logs every step in `AgentCommLog`.
5. **Are your risk and confidence scores ML probabilities?**  
   No — they are deterministic, transparent heuristic scores whose exact weights and formula are shown in the UI.

---

## 5. Recommended 6-Slide Presentation & Live Demo Order

1. **Slide 1 — Problem & Positioning:** Isolated alerts vs. ERI as a Level 2 correlation layer above Firewall & Antivirus.
2. **Slide 2 — System Architecture:** 4-agent sequence (`Email → File → Network → Log → Coordinator`).
3. **Slide 3 — Live Demo (Auth & Multi-Org):** Show `/login` (email validation + password toggle) and `/request-access` → approve in `/users-devices`.
4. **Slide 4 — Live Demo (Agents & Bounded Pipeline):** Run `/agents/manage` → **Run Bounded Pipeline Test** to show `AgentCommLog` guardrails, then show `/agents/email` (4-module score) and `/agents/network` (7-step trace).
5. **Slide 5 — Live Demo (Incident Investigation & Graph):** Open `/incidents/INC-2026-001` to show **Transparent Risk Assessment**, **Why Events Are Connected**, and `/correlations` (**Observed vs. Inferred** graph).
6. **Slide 6 — Verification, Limitations & Future Work:** Show `pytest tests/test_core_logic.py tests/test_evaluation_metrics.py tests/test_soc_orchestration.py tests/test_coordinated_intelligence.py tests/test_live_collectors.py tests/test_real_world_situations.py -v` (**31/31 passed**, Precision/Recall/F1 = 1.0 on 18-case synthetic suite), honest OS/credential limits, and Level 3 roadmap.

---

## 6. Quick Page-by-Page Viva Reference (All 17 Pages)

- **`/login` & `/request-access`:** Email regex validation, show/hide password toggle, 6-digit Email OTP verification (SMTP or local dev preview), and org/department approval gate.
- **`/` (Dashboard) & `/reports` (Audit Logs & Reports):** Live DB-backed KPIs, `System status: Monitoring`, **Live Event Stream** (`/api/evidence`), on-demand **Load Scenario Replay (Demo)**, and CSV report export.
- **`/agent-network` (Agent Network):** 4-Stage Live Pipeline Cards + Interactive Cyber Situation Graph (observed solid vs. inferred dashed) + 5-Axis Risk Radar + Investigation Swimlane Timeline.
- **`/investigations` (Investigations):** Dynamic Mini-SOC task queue, agent proposals & orchestrator validation decisions, scoped context, late-event reassessment, cancellation, and completion checks (`INSUFFICIENT_DATA` / `AWAITING_APPROVAL` / `RESOLVED` / `REOPENED`).
- **`/incidents` & `/incidents/:id`:** Multi-filter incident queue, Transparent Risk Assessment (`Severity != Confidence != Risk`), Why Events Are Connected (`observed` vs `inferred`), RBAC-gated response approval/dry-run/verification, and 13-section Markdown/JSON report export.
- **`/agents/email`, `/agents/file`, `/agents/network`, `/agents/log`:** Specialist analysis pages in attack sequence, plus automatic Email→File attachment handoff.
- **`/agents/manage`:** Agent health, Bounded Orchestrator trace (`AgentCommLog`), and Level 2 Autonomous Collectors (`IMAP`, `ERI-Monitored/`, `netstat`, `WinEvent`, plus `eri_collector.py`).
- **`/correlations`:** Org-isolated React Flow graph distinguishing solid (`observed`) vs. dashed (`inferred`) edges with Relationship Provenance.
- **`/users-devices`, `/integrations`, `/settings`:** Admin Email Allowlist Invites, Pending Request approval, Revoke/Restore user access, 30 monitored endpoints + `eri_collector.py` heartbeats, and retention/upload policy settings.
