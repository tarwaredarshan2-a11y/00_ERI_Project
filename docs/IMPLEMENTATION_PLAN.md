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

All six ERI-X modules, UI panels in `frontend/src/pages/InvestigationWorkspace.tsx`, 16 regression tests in `backend/tests/test_eri_x_capabilities.py`, and the 18-scenario evaluation/ablation report (`docs/ERI_X_EVALUATION_REPORT.md`) are implemented and verified:
- Semantic relationship hardening (`MENTIONED_DOMAIN`, `ASSOCIATED_WITH_USER`, device + hash/filename/PID `EXECUTED_BY`, `source_id` + `method` provenance gating).
- Independent corroboration gating (`>= 2` distinct agents & `source_id`s) and separate `agent_participation` vs `source_availability` metrics (`is_calibrated_probability: False`).
- Context-aware evidence gaps (`SOURCE_NOT_APPLICABLE`), `analysis_status == "completed"` coverage gating, collector freshness checks, and isolated `simulated_collector_states`.
- Stable `hypothesis_id`s with `AuditEventRecord` revision history, `insufficient_evidence` / `undetermined` outcomes, and explicit `deterministic_heuristic_ranking` score type.
- Role-authorized, audited, idempotent follow-up task dispatch (`execute=true`, `approved=true`) with missing/placeholder indicator blocking and safe partial-failure handling.
- Stale-cache invalidation (`_is_derived_stale`) across investigation GET routes on late-arriving evidence.
- Exact evidence-pair ground-truth TP/FP/FN, precision, recall, F1, false-association-rate, and comparative ablation across 18 scenarios (`S01`–`S18`).
