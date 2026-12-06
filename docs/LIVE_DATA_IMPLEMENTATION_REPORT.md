# ERI Live Ingestion Implementation Report

This report summarizes the current code paths and the configuration required to use them. It is not a claim that external accounts or production endpoints have been tested.

## Live-first startup and provenance

- Demo data is opt-in through `ERI_SEED_DEMO_DATA`; a new installation does not receive a built-in administrator password.
- Configure `PLATFORM_OWNER_EMAIL` and `PLATFORM_OWNER_PASSWORD` to create the platform owner. The owner workspace is separate from organization workspaces.
- Configure `ERI_LOCAL_DATA_ORGANISATION_ID` to an existing organization before local telemetry is assigned to it.
- Findings distinguish live, manual, recorded, and simulated sources. Replay data is loaded only through an explicit replay path.

## Collection paths

- The background collector loop runs independently from request handling and collects configured folder, network, Windows, and mailbox sources.
- `.eml` files can enter through configured folders or a configured mailbox. The Email Agent extracts attachments and the Coordinator can pass those bytes to the File Agent; later Network/Log tasks depend on findings and available telemetry.
- Domains found in email or files are indicators, not evidence of a connection. Network follow-ups use supplied flow/DNS records and mark related telemetry unavailable when none is present; IP reputation is not assessed without a live provider.
- The standalone endpoint collector authenticates with `ERI_COLLECTOR_TOKEN`, reports heartbeat and permission/collection status, sends selected Windows events and TCP metadata, and buffers batches locally when the server is unreachable.
- Persisted event keys now support repeated-batch deduplication for endpoint log/network events. A separate collector health record reports source state and errors.
- Gmail OAuth uses a read-only scope, encrypted tokens, an OAuth state, a bounded poll, and stored cursor/message metadata. Real Google OAuth must still be configured and exercised by the operator.

## Operator requirements

Set secrets in the root `.env`; do not commit them. Configure an existing tenant ID, collection folders, optional IMAP credentials, Google OAuth values, and SMTP only when those sources are intended. Run the endpoint collector on each authorized machine and use HTTPS outside localhost.

## Verification

Run the backend compile/test commands and frontend build shown in the root [README](../README.md). Their results are checkout- and environment-specific. The current report does not claim a live Google account, production EDR, or broad device/network scan has been tested.
