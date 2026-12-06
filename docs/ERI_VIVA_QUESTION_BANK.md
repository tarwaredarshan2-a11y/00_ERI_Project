# ERI — Viva & Technical Defence Question Bank

Each answer provides a **Short Answer**, **Technical Explanation**, and **Practical ERI Example** grounded in the actual codebase.

---

### 1. Why did you choose a multi-agent architecture?
- **Short Answer:** Cyberattacks cross email, file, network, and endpoint boundaries, so specialized analyzers coordinated centrally outperform isolated tools.
- **Technical Explanation:** `EmailSpecialistAgent`, `FileSpecialistAgent`, `NetworkSpecialistAgent`, and `EndpointLogSpecialistAgent` each encapsulate domain-specific parsing and rules, emitting a uniform `FindingSchema` to `InvestigationSupervisor`.
- **ERI Example:** A phishing `.eml` triggers Email Agent → File Agent (PDF JavaScript) → Network Agent (extracted C2 domain), unified into one incident.

### 2. Why not use one large AI model?
- **Short Answer:** A single monolithic LLM prompt overflows context, hallucinates security verdicts, and lacks deterministic provenance.
- **Technical Explanation:** ERI uses deterministic extractors (SHA-256, magic bytes, YARA regex, Shannon entropy, Sigma rules) as the primary authority; local Ollama `llama3.2` is strictly optional (`ERI_USE_OLLAMA=false` by default) for Network tool selection.
- **ERI Example:** Even if Ollama is offline, `NetworkSpecialistAgent` runs its 7-step deterministic loop without failing.

### 3. What exactly does the Coordinator do?
- **Short Answer:** It validates proposals, dispatches tasks under strict limits, maintains shared investigation state, correlates evidence, and evaluates completion.
- **Technical Explanation:** `InvestigationSupervisor` coordinates `TaskPlanner`, `TaskValidator`, `TaskDispatcher`, `InvestigationStateManager`, and `CompletionEngine`.
- **ERI Example:** When an email contains 5 URLs (including 1 duplicate and 1 `.local` domain), `TaskValidator` logs `deduplicated`, `skipped_invalid`, and `skipped_limit` (`max_followup_per_type=3`).

### 4. How do agents communicate?
- **Short Answer:** Strictly through Coordinator-managed `AgentTaskProposal` and `AgentTask` messages—never direct agent-to-agent calls.
- **Technical Explanation:** `AgentMessageRecord` and `AgentCommLog` persist every `task_proposal` and `task_dispatch` with `investigation_id` and `task_id`.
- **ERI Example:** `EmailSpecialistAgent` proposes `file_security`; `TaskValidator` approves it before `TaskDispatcher` runs `FileSpecialistAgent`.

### 5. How is evidence shared?
- **Short Answer:** Through `InvestigationStateManager.build_agent_context` using scoped `EvidenceRecord` references—without duplicating evidence rows.
- **Technical Explanation:** `build_agent_context` filters `shared_indicators` to the target agent's `supported_indicator_types` (`AgentCapability`).
- **ERI Example:** `NetworkSpecialistAgent` receives domain/IP indicators from the investigation, not raw email body text.

### 6. How do you prevent duplicate investigations?
- **Short Answer:** Using SHA-256 hashing (`hash_ref`), `Message-ID`/file mtime tracking, and `TaskValidator` deduplication.
- **Technical Explanation:** Both `file_agent` and `email_agent` compute `hashlib.sha256` on raw bytes; `scan_inbox_directory` and `poll_imap_inbox` skip hashes already in `EvidenceRecord`.
- **ERI Example:** Restarting the backend with the same `.eml` in `ERI-Monitored/` does not create a duplicate finding.

### 7. What happens if an agent fails?
- **Short Answer:** The failure or timeout is recorded visibly in `AgentTaskRecord` (`failed`/`timeout`) and never silently treated as "no threat."
- **Technical Explanation:** `TaskDispatcher.dispatch` enforces `ThreadPoolExecutor` timeouts and `max_retries`; malformed outputs (`not isinstance(res, AgentExecutionResult)`) are marked `failed`.
- **ERI Example:** Tested in `test_soc_orchestration.py` (`SlowAgent`, `CrashAgent`) and `test_coordinated_intelligence.py` (`BadReturnAgent`).

### 8. How does ERI work without internet?
- **Short Answer:** All 4 deterministic analyzers, local collectors (`ERI-Monitored/`, `netstat`, Windows logs), SQLite, and the React UI run 100% locally offline.
- **Technical Explanation:** External IMAP and threat-intel feeds are optional; `eri_collector.py` buffers telemetry in `collector_buffer.json` when the backend is unreachable.
- **ERI Example:** Dropping `.eml` or `.pdf` files into `ERI-Monitored/` works with zero internet access.

### 9. How do you detect malicious files?
- **Short Answer:** Safe static inspection only—UUID quarantine, SHA-256, magic-byte vs. extension verification, YARA-style regexes, and ZIP checks.
- **Technical Explanation:** `analyze_file` (`file_agent/analyzer.py`) never executes files; it detects disguised `MZ`/`ELF` binaries, `/JavaScript` in PDFs, and `AutoOpen` macros.
- **ERI Example:** A `.pdf` starting with `MZ` bytes triggers an extension/magic-byte mismatch (`high` severity).

### 10. How does ERI monitor network activity?
- **Short Answer:** It discovers local interfaces, snapshots active `ESTABLISHED` TCP sockets (`netstat -ano`) and Windows DNS cache (`Get-DnsClientCache`), and ingests Zeek TSV logs.
- **Technical Explanation:** `collect_host_network_snapshot` persists `NetworkInterfaceRecord` and `NetworkSessionRecord` (`visibility_scope="local_host_telemetry"`).
- **ERI Example:** Connections to port `4444` or high-entropy DNS labels ($H > 3.8$) trigger Network → Log coordination.

### 11. How does ERI detect USB activity?
- **Short Answer:** `collect_windows_security_logs` queries `Win32_LogicalDisk -Filter 'DriveType=2'`, and `EndpointLogSpecialistAgent` proposes `file_security` if USB file bytes are accessible.
- **Technical Explanation:** If a USB/QuickShare file path is logged without accessible bytes, ERI records `missing_telemetry` rather than guessing.
- **ERI Example:** Verified in `test_usb_activity_in_log_agent_triggers_file_agent` and `test_situation_d_quickshare_missing_file_reports_limitation`.

### 12. How are incidents generated?
- **Short Answer:** `persist_finding_and_correlate` groups findings sharing `domain`, `file_hash`, `user`, `ip`, or `device` within 24 hours, or creates an incident on `high`/`critical` findings.
- **Technical Explanation:** Normal/informational activity (Situation A) is stored as evidence without creating noisy incidents.
- **ERI Example:** Benign `q4_report.txt` produces `informational` evidence and `incident_id=None`.

### 13. How is risk calculated?
- **Short Answer:** A deterministic, explainable formula combining severity weight, confidence factor, distinct-agent bonus, exploit bonus, and asset impact after suppressing duplicates.
- **Technical Explanation:** Implemented in `risk.py:calculate_incident_risk`, returning `risk_score`, `risk_level`, and `risk_breakdown`.
- **ERI Example:** `INC-2026-920` in our live probe scored `75.5` (`high`) across 3 distinct agents.

### 14. How do you handle false positives?
- **Short Answer:** Risk-gating suppresses downstream cascades on informational emails, duplicate evidence is deduplicated, conflicts are surfaced, and humans approve disruptive responses.
- **Technical Explanation:** `detect_duplicate_and_conflicting_evidence` preserves opposing verdicts (`high` vs. `informational`) so analysts review disagreements.
- **ERI Example:** A benign colleague email stays `informational` with `0` follow-up tasks.

### 15. How do you protect sensitive information?
- **Short Answer:** PBKDF2-HMAC-SHA256 passwords, HS256 JWTs, `organisation_id` tenant isolation, RBAC (`require_roles`), `.env` secret separation, and static UUID quarantine.
- **Technical Explanation:** Every API query filters by `current_user.organisation_id`; secrets are never hardcoded in source or logged.
- **ERI Example:** An `analyst` attempting to approve an `admin` containment action receives HTTP `403 Forbidden`.

### 16. What is the difference between ERI and a traditional SIEM?
- **Short Answer:** Traditional SIEMs focus on centralized log storage and rule alerting; ERI adds **dynamic multi-agent investigation**, **observed vs. inferred entity graphs**, and **explicit uncertainty/missing-telemetry tracking**.
- **Technical Explanation:** ERI sits above firewalls/AV/SIEM feeds as a lightweight, explainable correlation and investigation layer.
- **ERI Example:** Instead of 3 separate alerts (email, PDF, DNS), ERI produces 1 correlated incident with a 13-section report.

### 17. What is implemented versus future scope?
- **Short Answer:** All 4 agents, dynamic `InvestigationSupervisor`, local live collectors, correlation/risk/reports, RBAC dry-run approvals, and the 17-page Command Center are implemented; Gmail/M365 OAuth, live VirusTotal/AbuseIPDB, elevated Sysmon service, and live EDR blocking are future scope.

### 18. What are the current limitations?
- **Short Answer:** IMAP needs `.env` credentials; Windows `Security`/`Sysmon` logs need Admin elevation; IP reputation uses `SIMULATED_BAD_IPS`; `netstat` sees local host traffic only; `test_eri.py` `TestClient` hangs on Python 3.14 Windows (`BlockingPortal`).

### 19. How would you deploy ERI in an organisation?
- **Short Answer:** Run the FastAPI backend + PostgreSQL on a central server behind HTTPS, configure `.env` IMAP/threat-intel keys, and deploy `backend/collector/eri_collector.py` as an elevated Windows Service on each endpoint.
