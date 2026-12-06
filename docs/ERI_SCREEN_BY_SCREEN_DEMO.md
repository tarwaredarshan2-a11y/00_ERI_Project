# ERI — Screen-by-Screen Live Demonstration Script

Follow this exact 12-screen sequence during your evaluation.

---

## Screen 1 — ERI Introduction and Dashboard
- **Route:** `/` (after signing in at `/login` with `admin@eri-sec.local`)
- **What to Click:** Log in → observe **Security Overview** (`/`). Toggle `24 hours` / `7 days` / `30 days`.
- **What to Show:** `System status: Monitoring`, `LIVE DATA` badge, 4 KPI cards (`Open incidents`, `Critical & high findings`, `Connected agents: 4/4`, `Monitored endpoints: 1`), `Security Activity` chart, `Agent Health`, `Recent Incidents`, `Live Event Stream`.
- **What to Say:**
  > *"ERI stands for Evidence-Based Risk Intelligence. Traditional firewalls and antivirus tools operate in silos and generate isolated alerts. ERI connects four specialist agents—Email, File, Network, and Endpoint Log—under a central Coordinator so cross-domain evidence is correlated into one explainable incident. Notice we are in Live Mode: zero fake incidents are pre-seeded. Zero incidents here simply means no threats have been observed in our current telemetry yet—not that the entire environment is guaranteed safe."*
- **Technical Explanation:** `GET /api/overview` queries SQLite (`IncidentRecord`, `EvidenceRecord`, `AgentStatusRecord`, `EndpointDeviceRecord`) scoped by `organisation_id`, bucketing timestamps dynamically.
- **Expected Result:** Dashboard loads `4/4` active agents, `1` real local host, and `0` incidents on a fresh Live DB.
- **Evaluator Takeaway:** ERI starts with honest live telemetry, not fabricated demo numbers.
- **Possible Questions:** *"Why does it show 0 incidents?"* → Explain `ERI_OPERATING_MODE=live` vs. `Load Scenario Replay (Demo)`.

---

## Screen 2 — Overall System Architecture
- **Route:** `/agent-network` (or architecture diagram in `README.md` / slides)
- **What to Click:** Click **Agent Network** in the sidebar under `COORDINATION`.
- **What to Show:** The `ERI COORDINATOR` node connected to `EMAIL AGENT`, `FILE AGENT`, `NETWORK AGENT`, and `LOG AGENT`, plus the 4-stage pipeline strip above.
- **What to Say:**
  > *"Information flows from data sources and background collectors into our normalization layer (`SecurityEvent`), then into the `InvestigationSupervisor`. The Coordinator dispatches tasks to specialist agents, stores normalized `FindingSchema` evidence in SQLite, runs entity correlation and risk scoring, and surfaces incidents and response approvals to the analyst."*
- **Technical Explanation:** Modular FastAPI backend (`app/collectors`, `app/ingestion`, `app/coordinator`, `app/agents`, `app/models`) with React + `@xyflow/react` + `recharts` frontend.
- **Expected Result:** Interactive topology renders cleanly.
- **Evaluator Takeaway:** Clear separation between ingestion, specialist analysis, coordination, and presentation.

---

## Screen 3 — Four Specialist Agents
- **Routes:** `/agents/email`, `/agents/file`, `/agents/network`, `/agents/log`
- **What to Click:** Visit each of the 4 pages under `INTELLIGENCE` in the sidebar:
  1. **Email Agent (`/agents/email`):** Show the form/upload for `.eml` and headers.
  2. **File Agent (`/agents/file`):** Upload a benign `.txt` or `.pdf` test file → click **Inspect File**.
  3. **Network Agent (`/agents/network`):** Click **Analyse Network Events** on a flow sample.
  4. **Log Agent (`/agents/log`):** Click **Analyse Log Events** on an endpoint log sample.
- **What to Say:**
  > *"Each agent has a focused responsibility. Email Agent scores Sender, URL, Content, and Attachment pillars and extracts attachment bytes. File Agent quarantines files with a UUID, computes SHA-256, checks magic bytes vs. extension, and runs YARA-style regexes without ever executing the file. Network Agent runs a 7-step bounded loop across 9 tools (DNS entropy, ports, beaconing, MITRE context). Log Agent applies Sigma-style process-lineage, encoded PowerShell, and auth-sequence rules."*
- **Technical Explanation:** All 4 agents implement `BaseAgent` (`backend/app/agents/base.py`, `registry.py`) and emit `FindingSchema` + `AgentTaskProposal`s. Network Agent uses `SIMULATED_BAD_IPS` for IP reputation and summarizes JSON flows (honestly disclosed).
- **Expected Result:** Each agent returns a structured finding with `finding_id`, `evidence_id`, `method`, and `limitations`.
- **Evaluator Takeaway:** Specialist agents emit standardized, provenance-backed findings rather than unstructured text.

---

## Screen 4 — ERI Coordinator and Multi-Agent Collaboration
- **Route:** `/agent-network` and `/investigations`
- **What to Click:** Open **Investigations** (`/investigations`) → click **`Run Network → Endpoint Chain`** → then open **Agent Network** (`/agent-network`) and select that investigation.
- **What to Show:**
  - `PROPOSE → VALIDATE → DISPATCH → SHARED STATE → COMPLETION`
  - Solid blue edges (executed/observed) vs. dashed amber edges (proposed/inferred/skipped).
  - Right-hand **Inspector + 5-Axis Risk Radar** and bottom **Swimlane Timeline**.
- **What to Say:**
  > *"Agents never call each other directly. When an agent discovers an indicator, it emits a structured `AgentTaskProposal`. The Coordinator's `TaskValidator` checks capability, permissions, duplicates, cycles, and depth/count limits. Validated tasks go to `TaskDispatcher` with timeouts and retries, update the shared investigation state, and the `CompletionEngine` decides whether the investigation is complete, waiting for data, or awaiting approval."*
- **Technical Explanation:** `InvestigationSupervisor` (`supervisor.py`), `TaskValidator` (`task_validator.py`), `TaskDispatcher` (`task_dispatcher.py`), `InvestigationStateManager` (`state_manager.py`), `CompletionEngine` (`completion_engine.py`).
- **Expected Result:** Both `network_security` and `log_analysis` tasks appear as `completed`, with proposals `approved` and timeline populated.
- **Evaluator Takeaway:** Genuine Coordinator-controlled orchestration, not 4 isolated scripts.

---

## Screen 5 — Live Data Collection and Background Monitoring
- **Route:** `/integrations` and `/agents/manage`
- **What to Click:** Sidebar → **Data Sources** (`/integrations`), then **Collectors & Agents** (`/agents/manage`).
- **What to Show:** `Live Data Source Health` cards (`configured`, `authenticated`, `running`, `health_state`, `permission_status`, `last_heartbeat`, `last_success`), plus `DEMO DATA` label on simulated enterprise connector toggles.
- **What to Say:**
  > *"In the background, `_background_collector_loop` runs every 30 seconds in a worker thread via `asyncio.to_thread` so it never blocks API requests. It polls our drop folders (`ERI-Monitored/` and `collector_inbox/`), discovers local network interfaces, snapshots `netstat` sockets and Windows DNS cache, reads Windows Application Event Logs and USB drives, and polls IMAP read-only when credentials are configured. Unconfigured IMAP or non-admin Windows Security logs are honestly reported—never faked as healthy."*
- **Technical Explanation:** `local_collectors.py` updates `CollectorHealthRecord` in SQLite; `GET /api/sources/health` merges runtime config with persisted DB health.
- **Expected Result:** Accurate health states (`active` / `connected_*`, `not_configured` for IMAP, `limited_non_admin` for Security log if non-elevated).

---

## Screen 6 — Live Demonstration of a Suspicious Email (Automatic Background Pickup)
- **Route:** Stay on `/` (**Dashboard**) or `/investigations`
- **What to Click / Do:** Copy your prepared `sample_phish.eml` (ideally one with a PDF `/OpenAction /JavaScript` attachment and external URL) into `backend\ERI-Monitored\`. Wait up to 30 seconds (no manual upload button!).
- **What to Say:**
  > *"I am now placing a suspicious `.eml` file directly into `ERI-Monitored/` without clicking any upload button on the website. Within 30 seconds, the background folder watcher detects the new file, computes its SHA-256 hash, triggers the Email Agent, automatically extracts the attachment bytes for the File Agent, and dispatches the extracted external domains to the Network Agent—all managed by the Coordinator."*
- **Technical Explanation:** `scan_inbox_directory` detects the stable file, calls `orchestrate_email_investigation` → `InvestigationSupervisor`, which executes Email → File → Network and correlates them into one `IncidentRecord`. Receiving the email is recorded as an **observed** indicator, not proof the user opened the attachment.
- **Expected Result:** Refresh `/` or `/investigations` after ~15–30s → new Investigation and Incident appear automatically in **Live Event Stream** and **Investigations**.

---

## Screen 7 — Investigation Details
- **Route:** `/investigations`
- **What to Click:** Click the newly created `INV-...` row on the left.
- **What to Show:** `Status` & `Verdict`, `Missing Telemetry` banner (e.g., if endpoint logs were absent), `Agent Tasks` table (`pending`/`completed`/`failed`), `Dynamic Task Proposals & Orchestrator Decisions`, and `Correlated Findings`.
- **What to Say:**
  > *"Here we see the complete shared state of the investigation: the triggering event, every task assigned, why the Coordinator approved or deduplicated each proposal, and explicit missing-telemetry notices so uncertainty is never hidden."*
- **Technical Explanation:** `GET /api/investigations/{id}` aggregates `InvestigationRecord`, `AgentTaskRecord`, `AgentTaskProposalRecord`, `EvidenceRecord`, and `AuditEventRecord`.

---

## Screen 8 — Evidence Correlation and Graph
- **Route:** `/correlations`
- **What to Click:** Sidebar → **Correlations** (`/correlations`).
- **What to Show:** Interactive React Flow graph connecting `user`, `file`, `domain`, `ip`, `device`, and `incident` nodes. Point out **solid** (`observed`) vs. **dashed** (`inferred`) edges and click a node/edge to inspect provenance.
- **What to Say:**
  > *"The Correlation Engine matches shared entities—domain, file hash, user, IP, and device—within a 24-hour window. Directly observed links are solid; inferred associations are dashed. Temporal proximity alone never proves causation; it highlights what the analyst should verify."*
- **Technical Explanation:** `correlation.py:build_correlation_graph` and `EvidenceLinkRecord`.

---

## Screen 9 — Incident Management
- **Route:** `/incidents` → `/incidents/:id`
- **What to Click:** Sidebar → **Incidents** → click the generated incident.
- **What to Show:** **Transparent Risk Assessment** (`Severity` vs. `Confidence` vs. `Risk Score` + formula), **Why Events Are Connected**, **AI-Assisted Investigation Summary** (What/Why/Assets/Confirmed/Uncertain), **Evidence Tabs**, and **Export Report** (`GET /api/incidents/{id}/export`).
- **What to Say:**
  > *"Individual findings are grouped into an Incident. Risk is calculated deterministically from severity weight, confidence factor, distinct-agent corroboration, exploit evidence, and asset impact—with duplicate evidence suppressed so repeated alerts cannot inflate the score. We keep Severity, Confidence, and Investigation Status separate."*
- **Technical Explanation:** `risk.py:calculate_incident_risk` and `report_builder.py:build_incident_report` (13-section Markdown/JSON report).

---

## Screen 10 — Security, Authentication and Response Management
- **Route:** `/incidents/:id` and `/users-devices`
- **What to Click:** On `/incidents/:id`, show **Recommended Actions** (approval status, dry-run mode). Then open **Devices** (`/users-devices`) to show user roles, OTP-verified access requests, and **Revoke/Restore** controls.
- **What to Say:**
  > *"Disruptive actions—like isolating an endpoint or blocking a domain—are never auto-executed without authorization. High-impact actions require an `admin` role (`403` for `analyst`), execute in `dry_run=true` mode by default, and support post-action verification that reopens the incident if containment fails."*
- **Technical Explanation:** `response_engine.py`, `responses.py`, PBKDF2-HMAC-SHA256 + HS256 JWT (`security.py`), org-scoped queries.

---

## Screen 11 — Other Important Features (Quick Tour)
- **Routes:** `/users-devices` (real local host + devices), `/reports` (Audit Logs & CSV Export), `/settings` (retention, upload limit, human approval toggle).
- **What to Say:** *"Briefly, ERI also maintains device inventory, CSV/Markdown audit exports, and organisation-level retention and approval policies."*

---

## Screen 12 — Conclusion
- **What to Say:**
  > *"In summary, ERI demonstrates a working, persistence-backed, local-first Multi-Agent Security Investigation Platform. Its core contribution is Coordinator-managed collaboration across Email, File, Network, and Endpoint Log agents with full provenance, transparent risk scoring, and honest reporting of missing telemetry. It is ready for controlled demonstration, with live enterprise connectors (IMAP OAuth, Sysmon elevation, live EDR blocking) clearly scoped as pilot/future configuration."*
