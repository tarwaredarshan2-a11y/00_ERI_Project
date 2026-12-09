# ERI Implementation and Remaining Work

The project has implementation across authentication/onboarding, specialist analyzers, Coordinator-managed investigations, persistence, configured collectors, and the React UI. This document replaces the earlier plan's blanket “completed/release candidate” claims.

## Implemented areas

- Four specialist analyzers and bounded Coordinator task workflows.
- Organization-scoped records, platform-owner bootstrap, access requests, and verification paths.
- SQLite persistence and additive startup migrations.
- Configured local collectors, authenticated endpoint ingestion, and offline endpoint buffering.
- Optional read-only Gmail OAuth flow with encrypted token storage.
- Dashboard, investigations, evidence, incident, source, settings, and platform-owner views.

## Remaining work before production

1. Complete role-by-role authorization review and tests on every sensitive route.
2. Verify configured upload caps in deployment, add total-request limits and throttling, and review safe defaults for exposed environments.
3. Configure and exercise real Gmail/IMAP, SMTP, Windows/Sysmon, and endpoint collector integrations.
4. Establish backup/restore, retention, privacy, audit-integrity, and operational monitoring.
5. Implement real response adapters only with explicit approval policy, verification, and rollback.
6. Evaluate detection quality against representative, labeled data and document false-positive/false-negative rates.
7. Test concurrency and migrations against the intended production database.

For current scope, use [Feature Inventory](ERI_FEATURE_INVENTORY.md), [Known Limitations](ERI_KNOWN_LIMITATIONS.md), and [Release Checklist](ERI_RELEASE_CHECKLIST.md).


## ERI-X Quality Hardening Status

All six ERI-X modules, UI panels in `frontend/src/pages/InvestigationWorkspace.tsx`, and 9 regression tests in `backend/tests/test_eri_x_capabilities.py` are implemented and verified:
- Semantic relationship hardening (`MENTIONED_DOMAIN`, `ASSOCIATED_WITH_USER`, device + hash/filename/PID `EXECUTED_BY`).
- Separate `agent_participation` and `source_availability` metrics plus multi-agent `CONFIRMED` gating.
- Context-aware evidence gaps (`SOURCE_NOT_APPLICABLE`), collector freshness checks, and isolated `simulated_collector_states`.
- Stable `hypothesis_id`s with `AuditEventRecord` revision history and explicit `deterministic_heuristic_ranking` score type.
- Analyst-approved follow-up task dispatch (`execute=true`, `approved=true`) through `TaskValidator` and `TaskDispatcher`.
- Ground-truth relationship TP/FP/FN, precision, recall, F1, and false-association-rate computation in scenario replay.
