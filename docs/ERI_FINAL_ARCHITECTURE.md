# ERI Architecture

## System overview

ERI is a local-first, multi-agent triage and investigation application. The backend uses FastAPI, SQLAlchemy, and SQLite by default; the frontend uses React, TypeScript, and Vite. External services and endpoint collectors are optional, separately configured inputs.

```text
Configured sources
  ├─ Manual email/file/network/log analysis
  ├─ Folder watcher and optional IMAP/Gmail
  ├─ Local host network + selected Windows events
  ├─ Authenticated standalone endpoint collector
  └─ Supported Zeek text ingestion
            │
            ▼
Specialist analyzers (Email / File / Network / Log)
            │ findings and bounded proposals
            ▼
ERI Coordinator → task validation/dispatch → correlation and risk assessment
            │
            ▼
Database persistence → investigation/incident views → analyst review
```

## Main components

- **Authentication and onboarding:** `backend/app/api/routes/auth.py`, `backend/app/core/security.py`, and the platform-owner UI support owner bootstrap, access requests, verification, and organization-scoped users.
- **Gmail:** `backend/app/integrations/gmail_oauth.py` and `backend/app/api/routes/gmail.py` implement optional read-only OAuth, encrypted token storage, bounded polling, and message deduplication. Live provider connectivity depends on Google configuration and consent.
- **Collectors:** `backend/app/collectors/local_collectors.py` handles configured local sources; `backend/collector/eri_collector.py` is a separately run endpoint agent. Neither is a full endpoint security sensor.
- **Specialists:** `backend/app/agents/` (`email_agent`, `file_agent`, `network_agent`, `log_agent`, and `registry.py`) perform deterministic static/metadata/log analysis (including the Network Agent's 7-step PDAO loop with port-scan & C2 detection and `soc_report` output) and emit capability-validated follow-up proposals and verification outcomes.
- **Coordinator:** `backend/app/coordinator/` (`supervisor.py`, `task_queue.py`, `task_validator.py`, `task_dispatcher.py`, `state_manager.py`, `completion_engine.py`, `correlation.py`, `report_builder.py`) dynamically orchestrates all 11 multi-agent combinations, runs same-depth independent tasks in parallel waves, builds org-scoped shared investigation memory (`AgentContext`), detects cross-agent contradictions (`telemetry_verification_gap`), and computes persisted collaboration metrics (`/api/investigations/metrics`).
- **Persistence:** `backend/app/models/db_models.py` defines organizations, users, findings/evidence, investigations, tasks, collector state, Gmail state, and related records. `backend/app/database/migrations.py` applies additive startup migrations.
- **Frontend:** `frontend/src/App.tsx` and `frontend/src/pages/` provide dashboard, specialist agent (including Network 7-step PDAO trace & SOC Report and `LIVE`/`MANUAL` badges), investigation, agent-network, correlation, persisted collaboration metrics (`AgentManagement.tsx`), IST (`Asia/Kolkata`) formatting, integration, device, report, and platform-owner views.

## Trust boundaries

Live source data must be distinguished from manual submissions and replay/synthetic fixtures. External collection requires explicit credentials/consent. Endpoint collectors require a shared configured token and HTTPS off localhost. Risk results are triage signals; only authorized human review should drive real-world response.

## Deliberate non-goals

ERI does not currently promise full-disk scanning, packet capture, mailbox quarantine, malware detonation, live EDR/firewall containment, or production-scale multi-tenant operations. See [Known Limitations](ERI_KNOWN_LIMITATIONS.md).
