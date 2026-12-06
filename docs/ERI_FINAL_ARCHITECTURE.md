# ERI Final Architecture

## 1. System Overview
**ERI (Evidence-Based Risk Intelligence)** is a local-first, Mini-SOC multi-agent cybersecurity investigation platform built on **FastAPI + SQLAlchemy 2.0 + SQLite/PostgreSQL** (backend) and **React 18 + TypeScript + Tailwind CSS + React Flow + Recharts** (frontend).

```text
Live / Manual / Replay Sources (IMAP, Downloads/, ERI-Monitored/, netstat/DNS, WinEvent/USB, Zeek, API)
        │
        ▼
Normalization & Deduplication (SecurityEvent, SHA-256, Message-ID, data_origin)
        │
        ▼
InvestigationSupervisor (AGENT PROPOSES -> VALIDATES -> DISPATCHES -> SHARED STATE -> COMPLETION ENGINE)
  ├── Email Security Agent (email_security)
  ├── File Security Agent (file_security)
  ├── Network Security Agent (network_security)
  └── Endpoint Log Analysis Agent (log_analysis)
        │
        ▼
Correlation Engine (24h Entity Match + Observed vs. Inferred Graph + Conflict/Duplicate Detection)
        │
        ▼
Risk Engine + Response Engine (RBAC Approval, Dry-Run Default, Post-Action Verification) + 13-Section Reports
        │
        ▼
ERI Evidence Intelligence Command Center (17-Page React Dashboard + /agent-network + /investigations)
```

## 2. Core Architectural Modules
- **Agent Contracts & Registry:** `backend/app/agents/base.py`, `backend/app/agents/registry.py` (`BaseAgent`, `AgentRegistry`, `AgentCapabilityRegistry`).
- **Dynamic Orchestration:** `backend/app/coordinator/{supervisor,task_planner,task_validator,task_dispatcher,task_queue,state_manager,completion_engine}.py`.
- **Correlation, Risk & Response:** `backend/app/coordinator/{correlation,risk,response_engine,report_builder}.py`.
- **Ingestion & Collectors:** `backend/app/ingestion/adapters.py`, `backend/app/collectors/local_collectors.py`, `backend/collector/eri_collector.py`.
- **Database & Migrations:** `backend/app/models/db_models.py`, `backend/app/database/{migrations,seed,session}.py`.
- **API Routes:** `backend/app/api/routes/{auth,overview,incidents,agents,evidence,integrations,investigations,responses}.py` + `WS /ws/live`.
