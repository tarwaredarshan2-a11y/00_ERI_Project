# INTEGRATION_GAP_ANALYSIS.md

## 1. Gaps Between Current Implementation & Master Prompt

### A. Data Contracts & Ingestion
- **Current:** `FindingSchema` (`schemas/finding.py`) is unified across all 4 agents, and `IncidentRecord` / `EvidenceRecord` store findings.
- **Gap:** Missing a formal **Normalised Event (`EventSchema`)** ingestion contract (`event_id`, `event_type`, `action`, `device_id`, `collection_status`) for Endpoint Collectors, file-activity events, and removable-media events.

### B. Email → File Attachment Handoff
- **Current:** `email_agent/analyzer.py` extracts attachment *filenames* only.
- **Gap:** Does not extract attachment bytes/SHA-256 hashes or pass attachment references to `file_agent` for static inspection.

### C. File Security Depth & Cross-Channel Movement
- **Current:** `file_agent/analyzer.py` checks SHA-256, magic bytes, regex YARA, URLs, and `.zip` member names.
- **Gap:** Missing decompression-bomb / archive-depth limits, PyMuPDF PDF inspection, oletools macro inspection, and correlation with endpoint file-activity/USB events.

### D. Network Management, Device Discovery & PCAP
- **Current:** `network_agent/analyzer.py` analyses JSON flow batches via a 7-step loop; `EndpointDeviceRecord` stores 30 seeded devices.
- **Gap:** Missing `networks`, `network_sessions`, `device_network_history`, and `data_usage` tables; missing PCAP file upload/parsing; missing hotspot/local-subnet authorised device discovery and network-usage threshold alerts.

### E. Endpoint Collector & Log Agent
- **Current:** `log_agent/analyzer.py` accepts JSON event lists; `local_collectors.py` scans `collector_inbox/` and parses Zeek TSV lines.
- **Gap:** Missing a real **Windows Endpoint Collector** (`backend/collector/` or `eri_collector.py`) with collector authentication, local buffering, Windows Event Log / Sysmon ingestion, USB arrival/removal events, and monitored-folder file events.

### F. Operating Modes & Multi-Tenant Graph Isolation
- **Current:** `seed.py` populates baseline incidents without a `mode` (`live` vs. `replay`) field; `/api/correlation-graph` is not scoped by `organisation_id`.
- **Gap:** Need explicit `mode` tagging (`live` vs. `scenario_replay`), a Scenario Replay endpoint, and `organisation_id` filtering on `/api/correlation-graph`.
