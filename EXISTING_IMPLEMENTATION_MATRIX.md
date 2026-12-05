# EXISTING_IMPLEMENTATION_MATRIX.md

Every component in `00_ERI_Project` classified strictly using the six required audit statuses.

| Domain / Component | File(s) | Status | Notes |
| --- | --- | --- | --- |
| **Core Backend & Auth** | `main.py`, `core/security.py`, `api/routes/auth.py` | **Implemented and tested** | PBKDF2-HMAC-SHA256, HS256 JWT, email validation, org/dept access requests tested in `test_core_logic.py`. |
| **Email Agent (3-pillar, 4-module)** | `agents/email_agent/analyzer.py` | **Implemented and tested** | `.eml` parsing, Sender/URL/Content/Attachment scoring, reported vs. independent auth distinction. |
| **Email Attachment Hash Handoff** | `agents/email_agent/analyzer.py` | **Partially implemented** | Extracts attachment filenames, not attachment bytes/SHA-256 hashes passed to File Agent. |
| **Gmail / MS Graph Connector** | — | **Missing** | No OAuth/Graph connector implemented in unified backend yet. |
| **File Agent (Static Quarantine, SHA-256, Magic, YARA regex)** | `agents/file_agent/analyzer.py` | **Implemented but untested** (in `test_core_logic.py`; tested in `test_eri.py`) | Quarantine UUID naming, SHA-256, magic-byte mismatch, regex YARA, URL extraction. |
| **File Agent (PyMuPDF, oletools, ClamAV, QR, Zip-bomb limits)** | — | **Missing** | Current analyzer uses regex + stdlib `zipfile` without decompression limits. |
| **Network Agent (7-step loop, 9 tools, DNS/Port/Beacon)** | `agents/network_agent/analyzer.py` | **Implemented and tested** | Bounded 7-step loop, MITRE context, optional Ollama (`llama3.2`), deterministic fallback. |
| **Network Registration, Scapy PCAP & Usage Limits** | — | **Missing** | No `networks`, `network_sessions`, `data_usage`, or Scapy PCAP parser. |
| **Log Agent (Sigma lineage, PS, Auth sequences)** | `agents/log_agent/analyzer.py` | **Implemented but untested** (in `test_core_logic.py`; tested in `test_eri.py`) | Analyses ingested JSON events; no Windows Event Log / Sysmon / Linux auditd native parser yet. |
| **ERI Endpoint Collector (Windows/Linux)** | `collectors/local_collectors.py` | **Partially implemented** | Drop-folder scanner & Zeek TSV adapter exist; no standalone Windows USB/Sysmon/file collector agent yet. |
| **Cross-Channel File Movement Investigation** | — | **Missing** | No USB/Quick Share/Bluetooth/channel-tracking correlation workflow yet. |
| **ERI Coordinator & Risk Engine** | `coordinator/correlation.py`, `risk.py`, `orchestrator.py` | **Implemented and tested** | 24h entity correlation, observed vs. inferred graph, Severity/Confidence/Risk separation, bounded orchestration. |
| **Multi-Tenant Graph Isolation** | `api/routes/evidence.py` | **Partially implemented** | `/api/evidence` filters by org, but `/api/correlation-graph` does not filter by `organisation_id`. |
| **Operating Modes (Live vs. Scenario Replay)** | `database/seed.py` | **Partially implemented** | Seeded baseline data exists, but no explicit `mode` tag or Scenario Replay endpoint. |
| **Frontend Dashboard (15 pages)** | `frontend/src/pages/` | **Implemented and tested** (build) | `tsc -b && vite build` passes; missing dedicated Network Management & File Activity pages. |
| **Inline Packet Blocking / Kernel EDR** | — | **Not feasible in current environment** | Level 2 laptop prototype; no kernel driver or inline gateway deployment. |
