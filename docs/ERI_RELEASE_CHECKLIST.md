# ERI Release and Demonstration Checklist

Use this checklist for a controlled academic demonstration. It is not production certification.

## Before running

- [ ] Copy `.env.example` to `.env`; configure a unique `SECRET_KEY`.
- [ ] Set `PLATFORM_OWNER_EMAIL` and a strong `PLATFORM_OWNER_PASSWORD`; do not use or publish default credentials.
- [ ] Set `ERI_LOCAL_DATA_ORGANISATION_ID` to an organization that exists, or leave automatic local ingestion unassigned.
- [ ] Review `ERI_SEED_DEMO_DATA`; enable it only when intentionally demonstrating recorded scenarios.
- [ ] Decide which authorized source(s) to demonstrate and confirm credentials, permissions, and health.
- [ ] Keep test messages and files benign and under your control; do not use live malware.

## Verification

- [ ] Backend compiles and each backend test module passes in its own process (test modules use different SQLite files).
- [ ] Frontend production build succeeds.
- [ ] Authenticate as the intended role; verify unauthenticated and unauthorized requests are rejected.
- [ ] Confirm a live source has a recent heartbeat and persisted evidence before calling it automatic.
- [ ] Submit a safe sample, follow the finding through the Coordinator/investigation/evidence views, and confirm provenance.
- [ ] Restart the application and verify persisted state remains available.
- [ ] Confirm error/permission states are visible; do not describe empty telemetry as “clean.”

## Production gate — not yet established

- [ ] Complete role/access-control and security review.
- [ ] Validate upload-size enforcement, throttling, secret rotation, HTTPS, and deployment settings.
- [ ] Configure and test each real external integration with approved credentials.
- [ ] Test database backup/restore, retention, concurrency, and incident recovery.
- [ ] Implement and validate any required live response adapters, with approvals and rollback.
- [ ] Obtain operational, privacy, and legal approval for monitoring scope.

## Current status

The project is suitable for a supervised demonstration when configured and verified locally. Do not label it production-ready based only on a passing build or unit tests.


## Latest Verified Baseline (ERI-X)

- `backend/tests/test_eri_x_capabilities.py`: `16/16` passed
- `backend/tests/test_soc_orchestration.py`: `12/12` passed
- `backend/tests/test_coordinated_intelligence.py`: `4/4` passed
- `cd frontend && npm run build` (`tsc -b && vite build`): passed (`0` errors)
- Evaluation benchmark (`S01`–`S18`): documented in [ERI-X Evaluation Report](ERI_X_EVALUATION_REPORT.md)
