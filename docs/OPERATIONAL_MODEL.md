# ERI Real-World Operational Model & Situational Intelligence

## 1. Deployment Configurations
- **Local Deployment:** ERI FastAPI backend + SQLite + React dashboard + background live collectors run on one authorised machine (`ERI_OPERATING_MODE=live`).
- **Organisation Deployment:** Central ERI server receives authenticated telemetry (`POST /api/collectors/heartbeat`, `POST /api/collectors/ingest`) from multiple `backend/collector/eri_collector.py` endpoint agents, correlating findings across devices and users while isolating data per `organisation_id`.

## 2. Continuous Operating Lifecycle
1. Startup runs non-destructive migrations (`run_migrations`) and minimal auth/host bootstrap (`seed_database`, zero fake incidents in `live` mode).
2. `_background_collector_loop` runs `run_all_collectors` every `30s` inside a worker thread (`asyncio.to_thread`), tracking per-source health in `CollectorHealthRecord`.
3. Incoming events are normalized (`SecurityEvent`), deduplicated by `SHA-256` / `Message-ID`, and evaluated by `InvestigationSupervisor` (`AGENT PROPOSES -> VALIDATES -> DISPATCHES -> SHARED STATE UPDATES -> COMPLETION ENGINE`).
4. Incidents and evidence persist in SQLite/PostgreSQL across restarts; analysts review, approve/reject (`POST /api/responses/{id}/decision`), dry-run/execute, and verify containment.

## 3. Situational Handling Summary
- **Normal Activity:** Informational findings are recorded without creating false-positive incidents.
- **Suspicious Email:** Triggers Email → File (attachments) → Network (external domains) → Log corroboration without assuming attachments were opened.
- **USB / Quick Share / Bluetooth:** Detects removable drives (`DriveType=2`) and accessible file bytes (`Log -> File`); explicitly logs `missing_telemetry` when OS permissions or app channels do not expose file bytes.
- **Suspicious Network / Auth / File Execution:** Correlates device, user, domain/IP, and process lineage; separates `observed` vs `inferred` links and never executes untrusted files.

## 4. Resilience & Failure Handling
- Offline endpoint collector buffers events locally (`collector_buffer.json`).
- Unconfigured IMAP, non-admin Windows Security logs, agent timeouts/crashes, and malformed agent outputs are recorded explicitly in `CollectorHealthRecord` and `AgentTaskRecord`—never silently treated as clean.
- Investigations support cancellation (`POST /api/investigations/{id}/cancel`), late-arriving reassessment (`POST /api/investigations/{id}/events`), and `INSUFFICIENT_DATA` verdicts.
