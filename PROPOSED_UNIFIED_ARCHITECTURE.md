# PROPOSED_UNIFIED_ARCHITECTURE.md

## 1. Architectural Style
**Modular Monolith** (FastAPI + SQLAlchemy + React/TypeScript) with strict logical boundaries between **Collectors**, **Ingestion**, **Specialist Agents**, **Central Coordinator**, **Storage**, and **Presentation**.

```text
[Authorized Sources]
  ├── .eml / Files / PCAP / Zeek / Sysmon Uploads (Live Mode)
  ├── ERI Windows Endpoint Collector (USB, Folder, Process, Auth, Net)
  └── Recorded Scenario Replay Bundles (Replay Mode, explicitly labelled)
          │
          ▼
[Ingestion & Validation Layer]
  ├── Pydantic EventSchema & FindingSchema validation
  ├── Collector / User JWT Auth + Organisation Isolation
  └── Size, Depth, & Timeout Guards
          │
          ▼
[4 Specialist Agents]
  ├── 1. Email Security Agent (3-pillar, attachment hash extraction)
  ├── 2. File Security Agent (Quarantine, SHA-256, Magic, YARA, PyMuPDF, oletools, Zip-safe)
  ├── 3. Network Security Agent (7-step loop, PCAP/Zeek, Network & Device Inventory, Usage)
  └── 4. Log Analysis Agent (WinEvent/Sysmon/Linux/JSON, USB & File Movement, Sigma rules)
          │
          ▼
[ERI Central Coordinator]
  ├── Entity Resolution (hash, domain, ip, user, device)
  ├── Cross-Channel Correlation (observed vs. inferred, missing-evidence tracking)
  ├── Transparent Risk Engine (Severity != Confidence != Risk)
  └── Bounded Orchestrator (dedup, risk-gate, max=3, 5s timeout, AgentCommLog)
          │
          ▼
[Storage (SQLite / PostgreSQL)] & [React Investigation Dashboard]
```

---

## 2. Proposed Incremental Implementation Sequence

Following **Section 20** of the Master Development Prompt, we will execute incrementally and test each phase before moving on:

| Phase | Scope | Key Deliverables |
| --- | --- | --- |
| **Phase 1 (Current)** | Audit & Redesign | `PROJECT_AUDIT.md`, `EXISTING_IMPLEMENTATION_MATRIX.md`, `TECHNOLOGY_AND_DEPENDENCY_AUDIT.md`, `INTEGRATION_GAP_ANALYSIS.md`, `PROPOSED_UNIFIED_ARCHITECTURE.md`. |
| **Phase 2** | Unified Backend & Contracts | Fix `/api/correlation-graph` org isolation; add `EventSchema` & `mode` (`live`/`replay`); add DB tables (`networks`, `network_sessions`, `collectors`, `endpoint_events`, `file_activity`, `data_usage`). |
| **Phase 3** | Upgrade 4 Specialist Agents | Email attachment SHA-256 handoff; File zip-bomb/depth limits (+ optional PyMuPDF/oletools); Network PCAP upload & network/device registration; Log Agent USB/file-activity rules. |
| **Phase 4** | Coordinator & Modes | Cross-channel file-movement correlation, missing/conflicting evidence detection, explicit Scenario Replay endpoint vs. Live Analysis mode. |
| **Phase 5** | Windows Endpoint Collector | Standalone authenticated Python collector (`eri_collector.py`) with consent banner, local buffering, Windows Event/USB/monitored-folder events. |
| **Phase 6** | Frontend Pages | Add **Network Management** & **File Activity** pages, Live vs. Replay mode badges, and Device Inventory trust/history views. |
| **Phase 7** | Validation & Final Polish | Full multi-agent scenario tests, latency/resource measurements, complete `API_DOCUMENTATION.md`, `DATABASE_SCHEMA.md`, `TESTING_AND_EVALUATION.md`, `KNOWN_LIMITATIONS.md`. |

**Next Step:** Confirm approval of this Phase 1 audit and unified architecture to begin **Phase 2 (Unified Backend & Contracts)**.
