# ERI Live Data Integration & Multi-Agent Upgrade Report (Phase 13)

## 1. What Was Changed for Live-First Real-World Operation
- **Live Mode by Default (`ERI_OPERATING_MODE=live`, `ERI_SEED_DEMO_DATA=false`):**
  - `backend/app/database/seed.py` no longer seeds 30 fake devices, fake agent task counts, or fake incidents (`INC-2026-001..003`) on startup.
  - Only authentication bootstrap (`ORG-001`, `admin@eri-sec.local`, `analyst@eri-sec.local`), zeroed `AgentStatusRecord` counters, and the **actual local host** (`socket.gethostname()`, real OS, real IP) are registered.
  - Recorded demo scenarios are separated into `seed_replay_scenario_data(db)` and `POST /api/replay/load` (`RECORDED_DATA`).
- **Real Local Collectors (`backend/app/collectors/local_collectors.py`):**
  - **Live File Watcher:** Tracks file creation, modification (`mtime_ns` + SHA-256), deletion, and movement across `collector_inbox/` and `ERI-Monitored/`, routing `.eml` and files through `orchestrate_event_investigation`.
  - **Live Network, Interface & DNS Collector:** Discovers real local IPv4 interfaces, subnets, and gateways (`NetworkInterfaceRecord`), captures active external TCP connections (`netstat -ano`) and Windows DNS client cache (`Get-DnsClientCache`), and persists `NetworkSessionRecord` (`visibility_scope="local_host_telemetry"`).
  - **Live Windows Event Log & USB Collector:** Reads Windows Application Event Logs, checks `Security` log permission honestly (`limited_non_admin` vs `ok`), and detects removable USB drives (`Win32_LogicalDisk DriveType=2`).
  - **Read-Only IMAP Poller:** Uses `BODY.PEEK[]` and `readonly=True` when `IMAP_USER`/`IMAP_PASSWORD` are configured in `.env`.
- **Persisted Collector Health & Live Feed:**
  - `CollectorHealthRecord` tracks `configured`, `authenticated`, `running`, `health_state` (`connected_collecting`, `connected_no_new_events`, `configured_not_authenticated`, `permission_denied`, `source_unavailable`, `unsupported_capability`), `permission_status`, `last_heartbeat`, `last_success`, `last_error`, and `events_collected_total`.
  - `GET /api/sources/health`, `GET /api/networks`, and `WS /ws/live` expose real backend state.

## 2. Verified Live & Orchestration Tests
- `test_core_logic.py` (7/7), `test_evaluation_metrics.py` (3/3), `test_soc_orchestration.py` (10/10), `test_coordinated_intelligence.py` (3/3), and `test_live_collectors.py` (4/4).

## 3. Honest External Dependencies & OS Limits
- **IMAP Live Mail:** Requires `IMAP_USER` and `IMAP_PASSWORD` (App Password) in `.env`.
- **Windows Security / Sysmon Logs:** Full process-creation Event ID `4688` / Sysmon Event ID `1` requires Administrator elevation; non-elevated runs report `limited_non_admin` honestly.
- **Network Visibility Scope:** `netstat` + `Get-DnsClientCache` observe the local host only—not other devices on an external router or mobile hotspot unless a gateway/Zeek/PCAP feed is configured.
