# ERI Known Limitations & Simulated Components (Phase 1 Baseline)

This document records every known architectural limitation, simulated/mocked component, and unconfigured external integration observed during the Phase 1 audit.

---

## 1. Simulated or Demo-Only Components

1. **Threat Intelligence Watchlist (`backend/app/agents/network_agent/analyzer.py`):**
   - `_tool_check_ip_reputation` checks destination IPs against a hardcoded set `SIMULATED_BAD_IPS` (`{"185.220.101.7", "185.220.101.44", "198.51.100.77", "45.155.205.233"}`). No live external threat-intel feed (AbuseIPDB, VirusTotal, OTX, MISP) is connected.
2. **Synthetic Endpoint Event in Email Orchestration (`backend/app/coordinator/orchestrator.py`):**
   - Step 3 (`orchestrate_email_investigation`, lines 332–344) constructs a synthetic `outlook.exe` event on hardcoded device `"WS-CORP-01"` when a recipient address is present, rather than querying real endpoint telemetry for that recipient.
3. **Seeded Demo Metrics & Devices (`backend/app/database/seed.py`):**
   - On an empty database, `seed_database()` populates static historical counts (`tasks_completed=148`, `92`, `415`, `630`), 30 synthetic `EndpointDeviceRecord` rows, 4 `IntegrationRecord` rows, and sample incidents/evidence.
4. **Simulated Integration Toggles (`backend/app/api/routes/integrations.py`):**
   - `POST /api/integrations/{id}/toggle` only flips `IntegrationRecord.status` between `"connected"` and `"disconnected"` in SQLite; it does not connect to or health-check Microsoft 365, CrowdStrike, Zeek, or Gmail APIs.
5. **PCAP Analysis Tool (`backend/app/agents/network_agent/analyzer.py`):**
   - `_tool_analyze_pcap` summarizes supplied JSON flow dicts; it does not parse binary `.pcap` / `.pcapng` packet captures.

---

## 2. Unconfigured / Environment-Dependent Integrations

1. **IMAP Live Email Poller (`backend/app/collectors/local_collectors.py`):**
   - `poll_imap_inbox` requires `IMAP_USER` and `IMAP_PASSWORD` in `.env` (`status: "not_configured"` by default). It reads `UNSEEN` messages only and cannot quarantine or move messages in Gmail/Outlook.
2. **SMTP Email OTP Delivery (`backend/app/core/config.py`):**
   - Falls back to `local_dev_preview` when `SMTP_HOST`/`SMTP_USER`/`SMTP_PASSWORD` are unset.
3. **ClamAV & Dynamic Malware Sandbox (`backend/app/agents/file_agent/analyzer.py`):**
   - No ClamAV daemon or dynamic sandbox is connected; file inspection is static-only using magic bytes and 5 regex-based YARA-style patterns.
4. **Windows Security / Sysmon Event Logs (`backend/app/collectors/local_collectors.py`):**
   - `collect_windows_security_logs` queries `Get-WinEvent -LogName Application -MaxEvents 5` because `Security` and `Sysmon` channels typically require elevated Administrator privileges.
5. **Local Ollama LLM (`backend/app/agents/network_agent/analyzer.py`):**
   - Disabled by default (`ERI_USE_OLLAMA=false`); falls back to deterministic tool selection.

---

## 3. Architectural & Testing Status (Post-Upgrade)

1. **Dynamic Multi-Agent Orchestration (Resolved):** `InvestigationSupervisor`, `TaskValidator`, `TaskDispatcher`, `TaskQueue`, `CompletionEngine`, and `AgentRegistry` now coordinate Email, File, Network, and Endpoint Log agents dynamically—including background `collect_host_network_snapshot` and `collect_windows_security_logs` when anomalies occur, and non-blocking `asyncio.to_thread` execution in `main.py`.
2. **Live-First Mode (Resolved):** `ERI_OPERATING_MODE=live` starts with `0` fake incidents and `1` real local host; recorded demo scenarios are isolated behind `POST /api/replay/load`.
3. **Database Migrations (Resolved):** `backend/app/database/migrations.py` handles additive schema migrations without dropping existing SQLite data.
4. **Remaining HTTP Test Runner Issue (`backend/tests/test_eri.py`):** Starlette's `TestClient` `BlockingPortal` still hangs on Python 3.14 Windows; all 31 backend logic, collector, orchestration, and situational tests pass in `test_core_logic.py`, `test_evaluation_metrics.py`, `test_soc_orchestration.py`, `test_coordinated_intelligence.py`, `test_live_collectors.py`, and `test_real_world_situations.py`.
