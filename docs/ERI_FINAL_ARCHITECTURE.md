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
- **Specialists:** `backend/app/agents/` contains email, file, network, and log analysis logic. These analyzers do not execute submitted files.
- **Coordinator:** `backend/app/coordinator/` plans/validates bounded specialist work, records task/communication history, and correlates evidence.
- **Persistence:** `backend/app/models/db_models.py` defines organizations, users, findings/evidence, investigations, tasks, collector state, Gmail state, and related records. `backend/app/database/migrations.py` applies additive startup migrations.
- **Frontend:** `frontend/src/App.tsx` and `frontend/src/pages/` provide dashboard, agent, investigation, incident, source, settings, report, and platform-owner views.

## Trust boundaries

Live source data must be distinguished from manual submissions and replay/synthetic fixtures. External collection requires explicit credentials/consent. Endpoint collectors require a shared configured token and HTTPS off localhost. Risk results are triage signals; only authorized human review should drive real-world response.

## Deliberate non-goals

ERI does not currently promise full-disk scanning, packet capture, mailbox quarantine, malware detonation, live EDR/firewall containment, or production-scale multi-tenant operations. See [Known Limitations](ERI_KNOWN_LIMITATIONS.md).
