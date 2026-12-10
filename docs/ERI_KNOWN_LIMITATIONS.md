# ERI Known Limitations and External Requirements

ERI is an academic investigation prototype. Do not deploy it as a production endpoint-protection, anti-malware, SIEM, or SOAR replacement without a separate threat model, security review, hardening, and operational testing.

## Collection and integrations

1. **No whole-device scan.** ERI does not recursively scan every drive, inspect every process, or capture all filesystem/network activity. The folder collector watches configured paths; Downloads monitoring is opt-in.
2. **Collection needs configuration.** Automatic collection requires the backend to stay running and a valid target organization (`ERI_LOCAL_DATA_ORGANISATION_ID`, or `ORG-PLATFORM` when `PLATFORM_OWNER_EMAIL` is configured). A page or collector status marked “ready” is not proof of new data collection; check timestamps and health.
3. **Email.** IMAP requires credentials and is read-only. Gmail OAuth requires a Google Cloud OAuth client, explicit user consent, a configured redirect URI, and `GMAIL_TOKEN_ENCRYPTION_KEY`. Authorised `platform_owner`, `admin`, and `analyst` users can connect their own isolated mailboxes via `/platform-owner` or `/integrations`, though Gmail behavior has not been validated against a live Google account in this development environment. ERI does not move, delete, or quarantine messages at Gmail/Outlook.
4. **Windows endpoint logs.** Collection covers selected `Application`, `System`, `Windows Defender`, `Security`, and `Sysmon` channels plus USB `DriveType=2` presence. `Security` and `Sysmon` availability depend on local policy, administrator rights, and Sysmon installation/configuration. Access or query failures appear as collector health errors (`permission_limited` / `collection_error`); an empty result is not proof the endpoint is clean.
5. **Network.** Local `netstat`/DNS data covers local interfaces, default gateway, `ESTABLISHED` TCP/UDP sockets, process-to-socket mapping, and Windows DNS cache (`local_host_telemetry` scope). It is not packet capture, TLS inspection, router monitoring, or visibility into other devices on a hotspot or LAN. The Zeek adapter accepts supported text records; a live Zeek sensor must be supplied separately.
6. **USB and file activity.** USB detection records removable-drive presence, not file reads/writes. Folder monitoring covers configured locations only; it is not kernel-level file movement or filesystem auditing.
7. **Third-party connectors.** Gmail OAuth and IMAP are distinct optional sources. Microsoft 365, EDR, firewall, threat-intelligence, and similar UI entries are not proof of connected provider APIs; inspect each integration's source-health state and implementation.

## Analysis and response

- Email, file, network, and log analyses are primarily deterministic heuristics/rules. They may miss novel threats or flag benign activity.
- File analysis is static. ERI does not execute files and does not provide a connected ClamAV scanner or dynamic malware sandbox by default.
- IP reputation is not assessed in this build because no live provider is configured. Recorded scenario data is synthetic and must not be presented as live telemetry.
- Correlation is an investigative association, not proof that one event caused another. Risk scores are decision support, not a calibrated probability of compromise.
- Response actions are proposals/dry-runs; no live endpoint isolation, firewall block, mailbox quarantine, or rollback adapter is included.

## Operations and security

- No default demo login should be used. Bootstrap the platform owner with `PLATFORM_OWNER_EMAIL` and a unique `PLATFORM_OWNER_PASSWORD`.
- Configure a stable, secret `SECRET_KEY`; the development fallback is generated at process startup and is unsuitable for production.
- Configure HTTPS for non-local endpoint collectors, protect the shared collector token, and restrict collector network access.
- Configure SMTP if users need email-delivered OTP or notifications. A local development preview is not delivery.
- Review role authorization, upload limits, rate limiting, secrets management, database backup/retention, audit integrity, and dependency updates before any production exposure.
- SQLite is the default development database. Do not assume production-grade concurrency, backup, retention, or PostgreSQL migration behavior without testing.

## Validation boundary

Unit tests and local demo flows use fixtures or synthetic inputs. They cannot establish real Gmail connectivity, full Windows event coverage, live third-party integration, malware detection effectiveness, or production readiness. Document the actual machine, permissions, environment variables, and test results for each demonstration.


## ERI-X Module Limitations

- **Heuristic Hypothesis Ranking:** `EvidenceHypothesisRecord.rank_score` is a `deterministic_heuristic_ranking`, not a statistically calibrated probability of attack.
- **Predefined Benchmark Scenarios:** Scenario replay (`S01`–`S10`) evaluates deterministic synthetic/recorded scenarios and fault profiles rather than a live enterprise SOC benchmark.
- **Controlled Follow-Up Dispatch:** Gap-driven task execution via `POST /api/investigations/{id}/optimize-tasks` requires explicit `approved=true` and only dispatches agents whose underlying local collectors/sources are available.
- **Unsupported Claims:** Do not claim calibrated attack probabilities, enterprise-scale live telemetry coverage, automated containment without human approval, or live threat-intelligence enrichment. See [ERI-X Evaluation Report](ERI_X_EVALUATION_REPORT.md) for measured 18-scenario benchmark results.
