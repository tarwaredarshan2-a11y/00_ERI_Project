# ERI Technical Explanation

This describes the current implementation at a high level. Exact collection coverage depends on environment configuration and available permissions.

## 1. Application structure

- **Backend:** FastAPI routes, SQLAlchemy models, SQLite by default.
- **Frontend:** React, TypeScript, Vite.
- **Configuration:** Root `.env` loaded by `backend/app/core/config.py`; never commit secrets.
- **Persisted state:** Organizations, users, evidence/findings, investigations/tasks, incidents, source health, and optional Gmail account/message state.

## 2. Specialist analyzers

- **Email:** Parses `.eml` or supplied email fields, scores message indicators, extracts URLs and attachment payloads. Authentication headers are reported input, not independent SPF/DKIM verification.
- **File:** Computes file hashes, checks selected type/signature patterns, inspects some archive content, and stores the submitted bytes in the configured quarantine directory. Files are not executed.
- **Network:** Evaluates supplied flow/domain information with deterministic heuristics. It does not perform deep packet inspection; external reputation is not assumed to be live.
- **Log:** Applies rules to supplied or collected event records. Detection is bounded by the events and fields available.

## 3. Coordinator and investigations

The Coordinator manages bounded task proposals and agent dispatch. It records task outcomes and communication traces, persists findings, and correlates entities into investigations/incidents. A follow-up is not guaranteed: input quality, risk thresholds, limits, and source availability affect the sequence.

## 4. Collection

- **Folder watcher:** Reads configured directories only. An `.eml` can enter the email workflow without a UI upload.
- **IMAP/Gmail:** Optional, read-only and credentials/consent dependent. Gmail requires OAuth client configuration and encrypted token storage.
- **Local network:** Captures point-in-time interface/connection/DNS metadata where supported; not all traffic.
- **Windows events:** Queries selected Security/Sysmon records where available. Non-events and permission failures must be distinguished.
- **Endpoint collector:** Separately run script reports heartbeat, selected Windows events, and TCP metadata; can buffer locally during a server outage.
- **Zeek:** Parser/ingestion support does not itself install or operate a Zeek sensor.

## 5. Provenance and persistence

Findings carry source and origin information. Keep live, manual, replay, and simulated records distinct. Event deduplication reduces repeated endpoint submissions; it does not mean ERI has exhaustive event capture.

## 6. Authentication and data protection

Passwords are hashed and API access uses JWTs. Gmail tokens are encrypted when the encryption key is configured; endpoint collector authentication uses a configured shared token. These controls do not replace HTTPS, secret rotation, role authorization review, or deployment hardening.

## 7. Responses and reports

Incident/report views support investigation and analyst review. Response actions are proposals/dry-runs unless a separate real adapter is implemented and validated. Never describe a recommendation as an executed containment action.

## 8. Test interpretation

Unit and integration tests verify specific local code paths with controlled inputs. They do not prove malware detection quality, whole-device coverage, live Google connectivity, or production readiness. See [Known Limitations](ERI_KNOWN_LIMITATIONS.md).
