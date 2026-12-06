# ERI Known Limitations (Release Candidate)

1. **IMAP Live Email Polling (`poll_imap_inbox`):** Requires `IMAP_USER` and `IMAP_PASSWORD` (App Password) in `.env`. Without credentials, it honestly reports `configured_not_authenticated`. Gmail OAuth2 and Microsoft Graph are not implemented.
2. **Windows `Security` & `Sysmon` Event Logs:** Non-elevated runs query `Application` logs and `Win32_LogicalDisk` (`DriveType=2`) USB drives, reporting `permission_status="limited_non_admin"` when `Security` logs require Administrator privileges.
3. **Network Visibility Scope:** `netstat -ano` + `Get-DnsClientCache` observe the local host only—not other devices on an external router or phone hotspot unless a gateway/Zeek feed is configured.
4. **Simulated IP Reputation & JSON PCAP Summary:** `_tool_check_ip_reputation` uses `SIMULATED_BAD_IPS` (no live VirusTotal/AbuseIPDB key configured), and `_tool_analyze_pcap` summarizes supplied JSON flow dicts rather than binary `.pcap` packets.
5. **Dry-Run Response Actions:** Disruptive containment actions (endpoint isolation, firewall/DNS block) execute in `dry_run=True` mode by default and require explicit RBAC human approval; live EDR/firewall APIs are not connected.
6. **HTTP Test Suite (`backend/tests/test_eri.py`):** Starlette's `TestClient` `BlockingPortal` hangs under Python 3.14 Windows; live HTTP routes are verified via Uvicorn + `httpx` and all 31 tests across the other 6 pytest suites pass.
