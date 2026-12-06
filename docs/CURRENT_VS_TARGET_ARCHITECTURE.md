# Current vs. Target Architecture

## 1. High-Level Comparison

| Architectural Dimension | Current ERI Architecture | Target Mini-SOC Architecture |
| --- | --- | --- |
| **Orchestration Model** | Hardcoded sequential function `orchestrate_email_investigation()` for email triggers only; other agents run standalone without triggering follow-ups. | Dynamic `InvestigationSupervisor` + `TaskPlanner` + `TaskValidator` + `TaskDispatcher` + `TaskQueue` driven by `AGENT PROPOSES -> ORCHESTRATOR VALIDATES -> TASK DISPATCHER EXECUTES -> SHARED STATE UPDATES`. |
| **Agent Extensibility** | 4 standalone analyzer functions (`analyze_email`, `analyze_file`, `analyze_network_events`, `analyze_log_events`) called directly by routes or `orchestrator.py`. | Common `BaseAgent` contract + `AgentRegistry` + `AgentCapabilityRegistry` with per-agent tool permissions, timeouts, and capability declarations (supporting future Identity, Cloud, Vulnerability agents). |
| **Data Ingestion & Normalization** | Direct route payloads, `local_collectors.py` (drop-folder, IMAP, `netstat`, `Get-WinEvent`), and Zeek TSV adapter; no unified event schema. | Modular ingestion adapters producing validated, timestamp-normalized `SecurityEvent` and `SecurityIndicator` records with explicit source metadata and synthetic-fixture labeling. |
| **Shared Investigation State** | Implicitly split across `EvidenceRecord`, `IncidentRecord`, and `AgentCommLog`. | First-class persistent `Investigation` state containing initial alert, events, findings, evidence, indicators, task proposals, pending/completed/failed tasks, agent messages, correlations, risk, response decisions, and lifecycle status. |
| **Evidence Graph & Correlation** | 24h exact-match on 5 keys (`domain`, `file_hash`, `user`, `ip`, `device`) in `correlation.py`; graph computed on-the-fly from `EvidenceRecord`. | Persistent Evidence Graph connecting Users, Devices, IPs, Domains, File Hashes, Processes, Emails, Alerts, Events, and Incidents; tracks observed vs. inferred links, temporal correlation, conflicting evidence, duplicate suppression, and relationship confidence. |
| **Completion Semantics** | Returns immediately after hardcoded steps finish or hit 5s/3-indicator cap. | Explicit `CompletionEngine` evaluating agent coverage, pending/failed tasks, unresolved indicators, conflicting/missing telemetry, correlation, risk, and response verification across 10 lifecycle states (`NEW` through `CLOSED`/`REOPENED`), returning `INSUFFICIENT_DATA` / `UNKNOWN` when evidence is incomplete. |
| **Risk Engine** | Deterministic formula in `risk.py` using max severity, average confidence, and distinct agent count. | Explainable multi-factor risk engine incorporating asset criticality, threat-intel confidence, execution/exploit evidence, cross-agent corroboration, and duplicate-evidence deduplication. |
| **Response & Approval** | JSON array `recommended_actions_json` on `IncidentRecord`; any authenticated user can `PATCH` `execution_status`. | Dedicated `ResponseAction` workflow with risk-based approval policies, RBAC authorization, dry-run mode, execution status, rollback guidance, audit trail, and post-action verification that can reopen incidents on failure. |
| **Frontend Views** | 15 pages including `Overview`, `Incidents`, `IncidentDetails`, 4 specialist pages, `AgentManagement`, `CorrelationExplorer`, `Integrations`. | Upgraded existing React/TS pages adding an **Investigation Workspace** (tasks, proposals, state, timeline, graph, risk explanation), **Agent Activity Monitor** (proposal -> validation -> dispatch), and **Response Approval** workflow with explicit `DEMO DATA` labeling where applicable. |

---

## 2. Interaction Flow Comparison

### Current Flow
```text
[Email / .eml] -> orchestrate_email_investigation()
                    ├─> analyze_email() -> persist_finding_and_correlate()
                    ├─> analyze_file() (attachments, <=3) -> persist_finding_and_correlate()
                    ├─> Risk Gate (medium/high/critical or attachment)
                    ├─> analyze_network_events() (<=3 domains, <=5s) -> persist_finding_and_correlate()
                    └─> analyze_log_events() (synthetic outlook.exe event) -> persist_finding_and_correlate()
```

### Target Flow
```text
[Ingestion Adapter] -> SecurityEvent -> Investigation (NEW -> TRIAGING -> INVESTIGATING)
                                              │
                                              ▼
                                    InvestigationSupervisor
                                     ├─ TaskPlanner / TaskQueue
                                     ├─ TaskValidator (capability, permissions, dedup, cycle, depth, budget)
                                     └─ TaskDispatcher (timeout, retry, failure recording)
                                              │
                                              ▼
                                    Specialist Agent (BaseAgent)
                                     ├─ Reads authorized Shared Investigation State
                                     └─ Returns AgentFinding + AgentTaskProposal[]
                                              │
                                              ▼
                                    Evidence Graph + Correlation + Risk Engine + CompletionEngine
                                     └─ AWAITING_DATA / AWAITING_APPROVAL -> ResponseAction -> VERIFYING -> RESOLVED/REOPENED
```
