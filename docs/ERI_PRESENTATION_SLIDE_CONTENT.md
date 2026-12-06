# ERI — 20-Slide Academic Presentation Outline

Total Recommended Time: **10–12 minutes** (plus live demo).

---

### Slide 1 — Title Slide (30s)
- **Title:** ERI — Evidence-Based Risk Intelligence
- **Subtitle:** A Local-First, Coordinated Multi-Agent Cybersecurity Investigation Platform
- **Bullets:** Team / Guide details · Domain: Cybersecurity & Multi-Agent Systems · Stack: FastAPI + SQLite + React/TypeScript
- **Visual:** ERI Command Center logo + dark navy SOC theme.
- **Speaker Notes:** Introduce ERI as a local Mini-SOC investigation platform.

### Slide 2 — Problem Statement (45s)
- **Bullets:**
  - Modern attacks span email, files, network connections, and endpoint processes.
  - Standalone tools (spam filters, AV, firewalls) emit isolated alerts without cross-domain context.
  - Analysts manually correlate logs across consoles, slowing triage.
- **Visual:** Siloed alerts diagram vs. attack chain.

### Slide 3 — Motivation (30s)
- **Bullets:**
  - SMEs and academic labs need explainable triage without uploading sensitive telemetry to cloud AI APIs.
  - Monolithic LLM prompts hallucinate verdicts and lack provenance.
  - Need deterministic evidence + bounded multi-agent collaboration.

### Slide 4 — Limitations of Existing Systems (45s)
- **Bullets:**
  - Single-tool scanners miss multi-stage chains (e.g., phishing `.eml` → PDF JS → C2 callback).
  - Enterprise SIEM/XDR tools require high cost, cloud lock-in, and complex setup.
  - Black-box risk scores fail to separate severity, confidence, and missing telemetry.

### Slide 5 — Proposed Solution: ERI (45s)
- **Bullets:**
  - 4 Specialist Agents (Email, File, Network, Endpoint Log) + Central Coordinator.
  - Strict Pydantic `FindingSchema` & `SecurityEvent` contracts.
  - Live-first local collectors + on-demand Scenario Replay.
- **Visual:** High-level ERI positioning table (Firewall vs. AV vs. ERI).

### Slide 6 — Project Objectives (30s)
- **Bullets:**
  - Automated multi-source ingestion (drop-folder, `netstat`/DNS, Windows logs, optional IMAP).
  - Dynamic Coordinator-managed task delegation (`PROPOSE → VALIDATE → DISPATCH`).
  - Explainable entity correlation (`observed` vs. `inferred`) and deterministic risk scoring.
  - Human-in-the-loop RBAC response approval with dry-run safety.

### Slide 7 — System Architecture (60s)
- **Bullets:**
  - Ingestion & Collectors → Normalization → `InvestigationSupervisor` → 4 Specialist Agents → Correlation & Risk Engine → SQLite/SQLAlchemy → React Command Center.
- **Visual:** Architecture diagram from `docs/ERI_FINAL_ARCHITECTURE.md`.

### Slide 8 — Four Specialist Agents (60s)
- **Bullets:**
  - **Email Agent:** 4-module weighted scoring (Sender, URL, Content, Attachment) + attachment extraction.
  - **File Agent:** UUID quarantine (no execution), SHA-256, magic bytes, YARA-style regexes, ZIP check.
  - **Network Agent:** Bounded 7-step loop across 9 tools, Shannon entropy DGA, MITRE ATT&CK, optional Ollama.
  - **Log Agent:** Sigma process lineage, encoded PowerShell, auth sequences, USB-to-File triggers.

### Slide 9 — Central Coordinator Architecture (45s)
- **Bullets:**
  - `AgentRegistry` & `AgentCapabilityRegistry` (extensible to future agents).
  - `TaskValidator`: capability, permission, domain validation, duplicate, cycle, depth (`3`), and task limits.
  - `TaskDispatcher`: per-agent timeouts, retries, explicit `failed` / `timeout` recording.
  - `CompletionEngine`: evaluates `INSUFFICIENT_DATA`, `AWAITING_APPROVAL`, `RESOLVED`, `REOPENED`.

### Slide 10 — Dynamic Multi-Agent Workflow (45s)
- **Bullets:**
  - `AGENT PROPOSES → ORCHESTRATOR VALIDATES → TASK DISPATCHER EXECUTES → SHARED STATE UPDATES`.
  - Email attachment → File Agent; External URL → Network Agent; Network anomaly → Log Agent; USB file → File Agent.
- **Visual:** Screenshot of `/agent-network` (4-Stage Pipeline + Situation Graph).

### Slide 11 — Live Data Collection & Background Monitoring (45s)
- **Bullets:**
  - Non-blocking `asyncio.to_thread` background loop (`30s` interval).
  - Monitors `ERI-Monitored/` & `collector_inbox/` (SHA-256 + mtime), `netstat` + `Get-DnsClientCache`, Windows Event Logs + USB `DriveType=2`, and read-only IMAP (`BODY.PEEK[]`).
  - Standalone `eri_collector.py` with offline JSON buffering.

### Slide 12 — Investigation Lifecycle & Resilience (30s)
- **Bullets:**
  - States: `NEW → TRIAGING → INVESTIGATING → AWAITING_DATA / AWAITING_APPROVAL → VERIFYING → RESOLVED / CLOSED / REOPENED`.
  - Supports late-arriving event reassessment and investigation cancellation.
  - Preserves conflicting findings and reports missing telemetry honestly.

### Slide 13 — Evidence Graph & Correlation (45s)
- **Bullets:**
  - 24-hour entity correlation on `domain`, `file_hash`, `user`, `ip`, `device`.
  - Distinguishes **observed** (solid) vs. **inferred** (dashed) links.
  - Suppresses duplicate evidence; temporal proximity ≠ causal proof.
- **Visual:** Screenshot of `/correlations`.

### Slide 14 — Transparent Risk Assessment (45s)
- **Bullets:**
  - Separates **Severity** (impact), **Confidence** (coverage), and **Risk Score** (`0–100`).
  - Deduplicates repeated evidence before scoring.
  - Factors: severity weight, confidence factor, distinct agents, exploit bonus, asset impact.

### Slide 15 — Technology Stack (30s)
- **Bullets:**
  - **Backend:** Python 3.14, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2.0, SQLite (`eri.db`).
  - **Frontend:** React 18, TypeScript 5.6, Vite, Tailwind CSS, TanStack Query, React Flow (`@xyflow/react`), Recharts.
  - **Auth & Security:** PBKDF2-HMAC-SHA256, HS256 JWT, RBAC (`admin` / `analyst`).

### Slide 16 — Database & Backend Architecture (30s)
- **Bullets:**
  - 19 SQLAlchemy tables including `investigations`, `security_events`, `agent_tasks`, `agent_task_proposals`, `evidence`, `evidence_links`, `incidents`, `response_actions`, `collector_health`, `audit_events`.
  - Non-destructive additive migrations (`migrations.py`) preserving data across restarts.

### Slide 17 — UI Walkthrough Screenshots (45s)
- **Bullets:**
  - `/` Security Overview (`LIVE DATA`), `/agent-network` (Pipeline + Graph + Radar + Swimlane), `/investigations`, `/incidents/:id`, `/integrations` (Source Health).
- **Visual:** 2–3 clean screenshots of the Command Center UI.

### Slide 18 — Testing & Verification (45s)
- **Bullets:**
  - **31/31 backend tests passing** across 6 pytest suites (`test_core_logic`, `test_evaluation_metrics`, `test_soc_orchestration`, `test_coordinated_intelligence`, `test_live_collectors`, `test_real_world_situations`).
  - **Frontend build:** `tsc -b && vite build` (`0` errors).
  - **Live Uvicorn probe:** Verified `15.87s` automatic `.eml` pickup, 3-agent collaboration, RBAC `403`/`200`, and restart persistence.

### Slide 19 — Limitations & Future Scope (45s)
- **Bullets:**
  - **Current Limits:** IMAP needs `.env` creds; Windows `Security`/Sysmon logs need Admin elevation; IP reputation uses `SIMULATED_BAD_IPS`; local host network scope only; response actions default to dry-run.
  - **Future Scope:** Gmail/M365 OAuth2, live VirusTotal/AbuseIPDB adapter, Sysmon/eBPF service, live EDR/firewall containment adapters.

### Slide 20 — Conclusion (30s)
- **Bullets:**
  - Delivered a working, persistence-backed, live-first Multi-Agent Mini-SOC platform.
  - Proves Coordinator-managed collaboration with full provenance and transparent risk.
  - Ready for controlled demonstration and academic/SME pilot.
