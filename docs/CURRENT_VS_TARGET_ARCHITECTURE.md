# Current ERI Architecture and Remaining Target Work

| Area | Current implementation | Remaining work before production |
| --- | --- | --- |
| Orchestration | Coordinator validates and dispatches bounded work to specialist agents; tasks and handoffs are persisted | Load testing, broader failure isolation, durable queueing, and operational observability |
| Agents | Email, File, Network, and Log analyzers return structured findings | External reputation/sandbox integrations and detection-quality evaluation |
| Ingestion | Manual endpoints, configured folders, optional IMAP/Gmail, local host telemetry, endpoint collector, and supported Zeek text | Additional provider integrations, schema/version governance, and more source-specific deduplication |
| Investigation state | Persisted investigations, tasks, findings, events, and late-arrival reassessment | Formal lifecycle review, retention, recovery, and stronger audit guarantees |
| Correlation | Entity-based evidence correlation and risk assessment | Calibrated scoring, larger-scale graph storage, and analyst evaluation |
| Access control | Platform-owner bootstrap, access requests, organization-scoped data, authenticated APIs | Independent RBAC review and authorization tests for every administrative operation |
| Response | Approval workflow and dry-run proposals | Real adapters only after approval policy, rollback, and verification are designed |
| Frontend | Dashboard, agents, investigations, incidents, data sources, reports, settings, and owner views | Accessibility review, end-to-end coverage, and confirmation that every settings control is effective |
| Operations | SQLite default, additive migrations, source health, and endpoint offline buffer | Production database, backups, retention jobs, monitoring, HTTPS, secret rotation, and recovery drills |

```text
Configured source → specialist analyzer → Coordinator validation/dispatch
                  → persisted task/finding/evidence → correlation/risk
                  → analyst review and (currently dry-run) response proposal
```

The target is not “scan every device automatically.” Any extension of collection scope must be explicitly installed, authorized, configured, and visible in source-health reporting. For current run steps, see [README](../README.md); for limits, see [Known Limitations](ERI_KNOWN_LIMITATIONS.md).
