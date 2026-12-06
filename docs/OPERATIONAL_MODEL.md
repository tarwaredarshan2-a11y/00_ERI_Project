# ERI Operational Model

## Deployment shape

ERI consists of a FastAPI backend, SQLAlchemy database (SQLite by default), React dashboard, and optional local collectors. A single-machine demonstration can collect only from that machine and configured folders. A central deployment can receive authenticated telemetry from separately run endpoint collectors, but it still requires explicit tenant configuration and secure transport.

## Lifecycle

1. On startup, ERI applies additive database migrations and optionally bootstraps a platform owner from environment credentials. Recorded scenario data is not loaded by default.
2. If enabled, a background loop runs collector work outside the API event loop. The ordinary local collector interval is controlled by `AUTO_COLLECTOR_INTERVAL_SECONDS`; Gmail polling is separately bounded by `GMAIL_POLL_INTERVAL_SECONDS`.
3. Sources submit bounded inputs: `.eml` or file bytes, IMAP/Gmail messages, local TCP/DNS metadata, selected Windows records, or supported Zeek text.
4. A specialist agent produces a structured finding. The Coordinator may validate and dispatch follow-up tasks; risk gates, task limits, source availability, and time budgets determine which agents run.
5. Findings, investigations, evidence references, tasks, communication traces, collector health, and incidents are persisted. Analysts review status and available response proposals in the dashboard.

## What “automatic” means

Automatic collection means only that an enabled collector periodically reads its configured source while the backend/endpoint collector is running. It does **not** mean all files, email providers, network traffic, or endpoints are monitored. A successful poll with no matching events is not a clean bill of health; inspect permission and health fields.

## Resilience boundaries

- Endpoint batches are buffered locally when the server is unavailable and submitted after reconnect.
- Repeated endpoint events are deduplicated using persistent keys; source hashes and provider cursors provide additional deduplication in relevant paths.
- Agent and collector errors are expected to be visible through task/source health. Operators must investigate stale heartbeat timestamps and error states.
- PostgreSQL scale-out, high availability, immutable audit storage, backup/restore drills, retention enforcement, alert paging, and production containment adapters are not established by this prototype.
