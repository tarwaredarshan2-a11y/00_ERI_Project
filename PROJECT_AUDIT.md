# PROJECT_AUDIT.md — ERI Existing Repository Audit

**Audit Date:** 2026-12-05  
**Repository:** `00_ERI_Project` (`https://github.com/tarwaredarshan2-a11y/00_ERI_Project`)

---

## 1. Executive Summary

ERI is currently a **working Level 2 modular monolith** built with FastAPI + SQLite (`backend/`) and React + TypeScript + Vite (`frontend/`). All four specialist agents (`email_security`, `file_security`, `network_security`, `log_analysis`), the Central Coordinator (`correlation.py`, `risk.py`, `orchestrator.py`), and a 15-page dashboard are present and functional for submitted/ingested evidence.

However, comparing the repository against the **Master Development Prompt**, several **Level 2/3 capabilities are still missing or partial**, including:
- Real **Windows Endpoint Collector** (USB arrival/removal, Sysmon/Windows Event Log forwarding, Quick Share/Bluetooth telemetry).
- **Network Registration, Device Discovery & Usage Tracking** (`networks`, `network_sessions`, `data_usage`, PCAP parsing via Scapy).
- **Cross-Channel File Movement Investigation** & **Operating Modes** (explicit separation of *Live Analysis* vs. *Scenario Replay* without seeded demo data mixing with live telemetry).
- **Deep File Inspection** (PyMuPDF, oletools, archive depth/decompression-bomb limits).

---

## 2. Repository Structure Inspection

```text
00_ERI_Project/
├── .env.example
├── README.md
├── start_eri.ps1
├── backend/
│   ├── requirements.txt
│   ├── app/
│   │   ├── main.py                  # FastAPI + lifespan DB init/seed
│   │   ├── core/                    # config.py, security.py (PBKDF2 + HS256 JWT)
│   │   ├── database/                # session.py, seed.py
│   │   ├── models/db_models.py      # 8 ORM tables
│   │   ├── schemas/                 # auth.py, finding.py, incident.py
│   │   ├── agents/                  # email_agent, file_agent, network_agent, log_agent
│   │   ├── coordinator/             # correlation.py, risk.py, orchestrator.py
│   │   ├── collectors/              # local_collectors.py (drop-folder + Zeek TSV)
│   │   └── api/routes/              # auth, overview, incidents, agents, evidence, integrations
│   └── tests/
│       ├── test_core_logic.py       # 6/6 passing synchronous unit/integration tests
│       └── test_eri.py              # ASGI HTTP test suite (unverified in sandbox due to anyio)
└── frontend/
    ├── package.json
    └── src/
        ├── App.tsx                  # 15 routes
        ├── pages/                   # Overview, Incidents, IncidentDetails, 4 Agents, Graph, etc.
        ├── components/              # MainLayout, Sidebar, Topbar, Card, Button, Badge
        ├── services/api.ts
        └── types/eri.ts
```

---

## 3. Bugs, Technical Debt & Security Findings Observed

1. **Multi-Tenant Gap in Correlation Graph (`backend/app/api/routes/evidence.py:62-68`):**  
   `get_correlation_graph()` calls `build_correlation_graph(db, incident_id=incident_id)` without filtering by `current_user.organisation_id`, allowing cross-org evidence nodes to appear when `incident_id` is omitted.
2. **Seeded Demo Data Mixed with Live Data (`backend/app/database/seed.py`):**  
   On empty DB startup, `seed_database()` inserts 4 baseline incidents, 30 endpoints, 7 integrations, and static `AgentStatusRecord` metrics (`cpu_pct`, `mem_mb`, `avg_processing_ms`). There is no `mode` (`live` vs. `replay`) flag separating seeded/replayed data from live ingested findings.
3. **Archive Expansion & File Limits (`backend/app/agents/file_agent/analyzer.py:80-87`):**  
   `zipfile.ZipFile` reads `infolist()[:30]` without checking total uncompressed size (zip-bomb protection) or nested archive depth.
4. **Simulated Integrations (`backend/app/api/routes/integrations.py`):**  
   `/api/integrations/{id}/toggle` only flips a DB status string (`connected`/`disconnected`) and does not connect to real external services.
5. **Sandbox ASGI Threadpool Limitation (`backend/tests/test_eri.py`):**  
   `anyio.to_thread.run_sync` hangs in the Windows Python 3.14 sandbox environment, so `test_eri.py` must be verified in local PowerShell outside the sandbox while `test_core_logic.py` verifies all core logic directly.
