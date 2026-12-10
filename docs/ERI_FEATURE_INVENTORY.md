# ERI Feature Inventory

This inventory describes the current implementation and its operating boundaries. “Implemented” means a code path exists; it does not claim that every optional external integration is configured or runtime-verified. See [Known Limitations](ERI_KNOWN_LIMITATIONS.md) before deployment.

| Area | Current status | What is present | Important boundary |
| --- | --- | --- | --- |
| Dashboard | Implemented | Organization-scoped overview, evidence and incident views, source/agent status | Counts reflect persisted data; they are not a guarantee of full-device coverage |
| Authentication and organization access | Implemented / partial | Password login, JWT sessions, access requests, email verification, owner approval, tenant-scoped records | Configure a platform owner and SMTP for real email delivery; review role enforcement before production |
| Email Security Agent | Implemented | Parses submitted email or `.eml`, extracts indicators and attachment bytes, produces a scored finding | Heuristic analysis; authentication headers are not independent cryptographic verification |
| File Security Agent | Implemented | SHA-256, file-type checks, curated static signatures, archive checks, quarantine storage | No execution, ClamAV service, or dynamic sandbox |
| Network Security Agent | Implemented | Bounded 7-step PDAO loop, C2 beaconing, SMB port-445 / multi-port reconnaissance detection, Shannon entropy DNS, `soc_report` JSON export, preset tabs UI, and org-scoped `NetworkSessionRecord` verification | Metadata only; IP reputation is not assessed without a configured live provider; no packet capture by default |
| Log Analysis Agent | Implemented | Applies rules to supplied/collected Windows (`Application`, `System`, `Defender`, `Security`, `Sysmon`, USB `DriveType=2`) event records, surfacing USB drive presence clearly | Only available event sources and fields can be analyzed |
| ERI Coordinator | Implemented | Dynamic orchestration across all 11 agent combinations (`E+F`..`E+F+N+L`), parallel same-depth wave execution, bounded validation, shared org-scoped context, contradiction tracking, and `/api/investigations/metrics` | Bounded workflow; not an autonomous enterprise SOAR |
| Multi-agent orchestration | Implemented | Specialist findings trigger dynamic parallel/sequential follow-up tasks (`test_master_collaboration.py` verifies all 11 combinations); state, verification outcomes, and conflicts persist | Which agents run depends on source, evidence, risk gates, time, and configured telemetry |
| Investigation management | Implemented | Investigation state, tasks, proposals, timeline/audit events, late-event reassessment | Missing source data can leave an investigation awaiting data |
| Incident management | Implemented | Correlated findings, incident detail, status and response recommendations | Incident is an analyst workflow record, not proof of compromise |
| Evidence and correlation | Implemented | Findings, evidence references, entity links, deduplication and risk context | Correlation is an investigative lead; inferred relationships are not causation |
| Risk assessment | Implemented | Explainable severity/confidence/risk fields and deterministic scoring | Rule quality and input coverage bound the result |
| Endpoint and background collectors | Partial | Configured folder scan, host network snapshot (TCP/UDP sockets, DNS cache, interfaces), Windows events (`Application`, `System`, `Defender`, `Security`, `Sysmon`, USB), optional IMAP/Gmail polling, standalone collector | Requires backend running, organization mapping (`ERI_LOCAL_DATA_ORGANISATION_ID` or `ORG-PLATFORM`), and source permissions/configuration |
| Network monitoring | Partial | Local interface, gateway, active TCP/UDP socket metadata, and DNS cache (`local_host_telemetry`); optional Zeek line ingestion | No full packet capture, router-wide visibility, or other-device discovery by default |
| USB and file movement | Partial | Removable-drive presence and configured-folder file detection | Not USB file-access auditing or full-filesystem monitoring |
| Device management | Implemented / partial | Organization-scoped endpoint inventory and collector heartbeat | A heartbeat does not attest that a device is healthy or fully monitored |
| Integrations | Partial / simulated | Multi-tenant read-only Gmail OAuth (`/integrations` & `/platform-owner`) with `gmail_oauth_poller` health tracking, optional read-only IMAP, Zeek parser, source-health UI | Several connector cards/toggles are presentation/configuration records, not live third-party integrations |
| Database persistence | Implemented | SQLAlchemy models, SQLite default, additive startup migrations | PostgreSQL deployment and migration behavior require separate validation |
| Notifications | Partial | OTP and access-request notification paths with status reporting | Delivery requires SMTP; no guaranteed critical-alert paging service |
| Audit logging | Implemented / partial | Owner/access/investigation and response-related audit records | Audit coverage is not yet a tamper-proof compliance log |
| Response management | Partial | Approval workflow and dry-run response proposals | No live EDR, firewall, DNS, or mailbox quarantine adapter |
| Reports and exports | Implemented / partial | Incident/investigation views and available report/export endpoints | Not a compliance-certified reporting system |
| Settings and configuration | Partial | Environment-based configuration and settings UI | Some displayed settings may not be effective runtime controls; use documented environment variables |
| Security controls | Partial | Password hashing, JWT, tenant scoping, collector token, encrypted Gmail tokens, bounded workflows | Require a dedicated security review and deployment hardening before production |
| Error handling and recovery | Partial | Agent task outcomes, collector health, bounded retries, endpoint offline buffer | External outages, permissions, and persistence failures still require operator monitoring |
| Scenario replay | Implemented | Explicit recorded/synthetic scenario loading | Replay records must not be presented as live telemetry |

## Additional components

ERI also contains an agent communication trace, task proposal validation, Zeek TSV ingestion, optional local-LLM configuration, quarantine file storage, Gmail OAuth state records, collector health records, and endpoint offline buffering. None of these expands visibility beyond the configured input sources.


## ERI-X Evidence-Aware Capabilities (Implemented & Verified)

| Capability | Status | Source Files | APIs & Persistence | Verification |
| :--- | :--- | :--- | :--- | :--- |
| Typed Evidence Relationship Validator | Implemented & Verified | `backend/app/coordinator/relationship_validator.py` | `GET /api/investigations/{id}/relationships`, `EvidenceRelationshipValidationRecord`, `EvidenceLinkRecord` | `test_false_relationship_rejection_same_domain_and_temporal`, `test_device_attribution_vs_user_association`, `test_process_execution_attribution` |
| Evidence Reliability & Contradiction Engine | Implemented & Verified | `backend/app/coordinator/confidence_engine.py` | `GET /api/investigations/{id}/confidence`, `GET /api/investigations/{id}/conflicts`, `EvidenceConflictRecord` | `test_eri_x_capabilities.py` + `test_soc_orchestration.py` |
| Context-Aware Evidence Gap Detector | Implemented & Verified | `backend/app/coordinator/gap_detector.py` | `GET /api/investigations/{id}/evidence-gaps`, `EvidenceGapRecord` | `test_context_aware_evidence_gaps`, `test_collector_state_isolation_in_scenario_replay` |
| Alternative Hypothesis Generator (Stable IDs + Audit) | Implemented & Verified | `backend/app/coordinator/hypothesis_engine.py` | `GET /api/investigations/{id}/hypotheses`, `EvidenceHypothesisRecord`, `AuditEventRecord` | `test_hypothesis_id_stability_and_audit_history` |
| Gap-Driven Task Optimizer & Approved Dispatch | Implemented & Verified | `backend/app/coordinator/task_planner.py`, `backend/app/api/routes/investigations.py` | `POST /api/investigations/{id}/optimize-tasks`, `AgentTaskProposalRecord`, `AgentTaskRecord` | `test_task_optimizer_recommendation_and_approved_dispatch` |
| Isolated Scenario Replay & Ground-Truth Metrics | Implemented & Verified | `backend/app/coordinator/scenario_engine.py` | `GET /api/research/scenarios`, `POST /api/research/scenarios/{id}/replay`, `GET /api/research/evaluations`, `InvestigationEvaluationRecord` | `test_collector_state_isolation_in_scenario_replay`, `test_exact_pair_ground_truth_prevents_duplicate_tp`, `docs/ERI_X_EVALUATION_REPORT.md` |
| Investigation Workspace ERI-X Panels | Implemented & Verified | `frontend/src/pages/InvestigationWorkspace.tsx` | Consumes all ERI-X endpoints | `cd frontend && npm run build` (`tsc -b && vite build`) |
