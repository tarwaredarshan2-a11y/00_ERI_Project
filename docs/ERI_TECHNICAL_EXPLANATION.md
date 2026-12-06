# ERI — Technical Explanation (Engineering Deep-Dive)

This document explains the exact engineering behind all 15 core technical topics in ERI, grounded strictly in the implemented repository.

---

### 1. Multi-Agent Systems
ERI implements a **hierarchical, Coordinator-supervised multi-agent architecture** rather than autonomous peer-to-peer agents. Four specialist agents (`EmailSpecialistAgent`, `FileSpecialistAgent`, `NetworkSpecialistAgent`, `EndpointLogSpecialistAgent` in `backend/app/agents/registry.py`) implement `BaseAgent` (`backend/app/agents/base.py`) and register capabilities in `AgentCapabilityRegistry`. Agents cannot invoke one another directly; they return `AgentExecutionResult` containing a normalized `FindingSchema` and structured `AgentTaskProposal`s.

### 2. Event-Driven Architecture & Background Polling
In `backend/app/main.py`, FastAPI's `lifespan` starts `_background_collector_loop()`, which runs `run_all_collectors()` every `30s` inside a worker thread (`await asyncio.to_thread(_run_collectors_once)`) so synchronous `subprocess.run` and `time.sleep` calls never block HTTP/WebSocket handlers. Newly detected files/emails/anomalies immediately trigger `InvestigationSupervisor` synchronously within that collection cycle.

### 3. Central Orchestration (`InvestigationSupervisor`)
Located in `backend/app/coordinator/supervisor.py`, the supervisor executes:
`AGENT PROPOSES → TaskValidator VALIDATES → TaskQueue / TaskDispatcher EXECUTES → InvestigationStateManager UPDATES → CompletionEngine EVALUATES`.
`TaskValidator` (`task_validator.py`) enforces capability checks, delegation permissions, external-domain validation, deduplication, cycle detection, `max_depth=3`, `max_followup_per_type=3`, and `max_tasks=12`.

### 4. Event Normalisation
`backend/app/ingestion/adapters.py` (`normalize_ingestion_event`) validates incoming `email`, `file`, `network`, `endpoint_log`, `auth`, and `threat_intel` payloads, normalizes timestamps to UTC, extracts `SecurityIndicator`s, and produces a Pydantic `SecurityEvent` (`backend/app/schemas/soc.py`) tagged with `source_id`, `source_type`, and `is_synthetic`.

### 5. Evidence Provenance
Every finding (`FindingSchema` in `backend/app/schemas/finding.py`) and `EvidenceRecord` (`db_models.py`) preserves `finding_id`, `evidence_id`, `investigation_id`, `task_id`, `source_id`, `method`, `confidence_method`, `hash_ref`, `raw_excerpt`, `limitations`, and `data_origin` (`LIVE_DATA`, `RECORDED_DATA`, `SIMULATED_DATA`, `MANUALLY_UPLOADED_DATA`).

### 6. SHA-256 Hashing
Both `file_agent/analyzer.py` and `email_agent/analyzer.py` compute `hashlib.sha256(...).hexdigest()` on raw file bytes and raw `.eml` bytes. `scan_inbox_directory` and `poll_imap_inbox` (`local_collectors.py`) query `EvidenceRecord.hash_ref` before orchestration so identical files or `.eml` messages are deduplicated—even across server restarts.

### 7. Static File Analysis (`file_agent/analyzer.py`)
Untrusted files are **never executed**. Bytes are written to `QUARANTINE_DIR` under a server-generated UUID filename, checked against `MAGIC_SIGNATURES` (`%PDF-`, `PK\x03\x04`, `MZ`, `\x7fELF`, PNG/JPEG) to detect extension spoofing, scanned with 5 curated YARA-style regexes (`EICAR`, `PDF_Embedded_JavaScript`, `Office_Macro_AutoExec`, `Suspicious_PowerShell_Payload`, `Credential_Form_Action`), checked for ZIP decompression bombs (`50 MB` limit), and parsed for embedded URLs.

### 8. Network Metadata Analysis (`network_agent/analyzer.py` & `local_collectors.py`)
- **Collector:** `collect_host_network_snapshot` discovers local interfaces (`Get-NetIPConfiguration` + `socket` fallback), captures `ESTABLISHED` TCP sockets (`netstat -ano`), and reads `Get-DnsClientCache`, persisting `NetworkInterfaceRecord` and `NetworkSessionRecord` (`visibility_scope="local_host_telemetry"`).
- **Agent:** Runs a bounded 7-step loop (`MAX_STEPS = 7`) across 9 tools, computing Shannon entropy ($H > 3.8$) for DGA/long DNS labels, flagging C2 ports (`4444`, `5555`, `1337`, `6667`, `31337`, `9001`), beaconing, large transfers (`>50 MB`), and mapping MITRE ATT&CK (`T1046`, `T1071.001`, `T1041`). *Limitation:* `_tool_check_ip_reputation` uses `SIMULATED_BAD_IPS` and `_tool_analyze_pcap` summarizes JSON flows.

### 9. Log Analysis (`log_agent/analyzer.py` & `local_collectors.py`)
Detects Office/PDF child shell processes (`winword.exe`/`outlook.exe` → `powershell.exe`/`cmd.exe`), obfuscated PowerShell (`-enc`, `-EncodedCommand`, `FromBase64String`), privilege escalation (`SeDebugPrivilege`, `net localgroup administrators`, `sudo`), and temporal auth sequences (`>=3` failures followed by success). `collect_windows_security_logs` reads `Application` logs and `Win32_LogicalDisk DriveType=2` (USB), reporting `limited_non_admin` honestly when `Security` logs require elevation.

### 10. Cross-Domain Correlation (`correlation.py`)
`persist_finding_and_correlate` matches `domain`, `file_hash`, `user`, `ip`, and `device` across `EvidenceRecord`s within a 24-hour window, creating/updating `IncidentRecord` and persisting `EvidenceLinkRecord` edges tagged as `observed` vs. `inferred`. `detect_duplicate_and_conflicting_evidence` flags duplicate hashes/signatures and opposing severity assessments (`high`/`critical` vs. `informational`/`low`) on the same entity.

### 11. Risk Assessment (`risk.py`)
`calculate_incident_risk` deduplicates repeated evidence first, then computes:
$$\text{Risk} = \min\left(100,\; \text{SeverityWeight} \times \left(0.55 + 0.45 \times \frac{\text{Confidence}}{100}\right) + (\text{DistinctAgents} - 1) \times 4.5 + \text{ExploitBonus} + \text{ImpactBonus}\right)$$
Severity (`SeverityWeight`), Confidence (`confidence_pct`), Business Impact (`asset_criticality`), and Risk Score are returned as distinct fields in `risk_breakdown`.

### 12. JWT Authentication & RBAC (`security.py`, `auth.py`, `responses.py`)
Passwords use PBKDF2-HMAC-SHA256 (`120,000` iterations, 16-byte random salt). Tokens are HS256 JWTs verified with `hmac.compare_digest`. All queries are scoped by `current_user.organisation_id`. High-impact `ResponseAction` approvals require `user.role == "admin"` (`403` for `analyst`).

### 13. Database Persistence & Migrations (`db_models.py`, `migrations.py`)
SQLAlchemy 2.0 ORM manages 19 tables in SQLite (`eri.db`). `run_migrations(engine)` creates missing tables and runs additive `ALTER TABLE` statements on startup without dropping existing data.

### 14. Collector Health Monitoring (`local_collectors.py`, `investigations.py`)
`_upsert_collector_health` persists `CollectorHealthRecord` (`configured`, `authenticated`, `running`, `health_state`, `permission_status`, `last_heartbeat`, `last_success`, `last_error`, `events_collected_total`) exposed at `GET /api/sources/health`.

### 15. Failure Handling & Recovery (`task_dispatcher.py`, `completion_engine.py`, `eri_collector.py`)
`TaskDispatcher` uses `ThreadPoolExecutor` timeouts and `max_retries`, recording `timeout` or `failed` tasks visibly—never silently treating a failed/unavailable/malformed agent as clean. `CompletionEngine` returns `INSUFFICIENT_DATA` when telemetry is missing and `REOPENED` if post-action verification fails. `eri_collector.py` buffers batches in `collector_buffer.json` when offline.
