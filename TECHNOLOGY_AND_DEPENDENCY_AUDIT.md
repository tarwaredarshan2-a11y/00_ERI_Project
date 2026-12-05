# TECHNOLOGY_AND_DEPENDENCY_AUDIT.md

## 1. Backend Dependencies (`backend/requirements.txt`)

| Package | Specified | Purpose in ERI | Audit Notes |
| --- | --- | --- | --- |
| `fastapi` | `>=0.115.0` | REST API & lifespan | Working; sync routes use `anyio` threadpool. |
| `uvicorn[standard]` | `>=0.30.0` | ASGI server | Working. |
| `sqlalchemy` | `>=2.0.35` | ORM (`eri.db` SQLite / PostgreSQL) | Working; no Alembic migrations yet (`create_all` only). |
| `pydantic` | `>=2.9.0` | Data contracts & validation | Working. |
| `python-multipart` | `>=0.0.12` | File / `.eml` uploads | Working. |
| `httpx` | `>=0.27.0` | ASGI test client | Working. |
| `pytest` | `>=8.3.0` | Automated test runner | Working (`test_core_logic.py` 6/6 passed). |
| `ollama` | *Not listed* | Optional Llama 3.2 Network Agent mode | Imported lazily in `network_agent/analyzer.py` when `ERI_USE_OLLAMA=true`; safely optional. |

### Candidate Additions for Upcoming Phases (Lightweight, CPU-Only)
- `pymupdf` (`fitz`) — Safe static PDF structure/JavaScript/embedded-object inspection.
- `oletools` — Static Office macro (`VBA`) extraction without execution.
- `scapy` (or `dpkt`) — Offline PCAP parsing for uploaded `.pcap`/`.pcapng` files.
- `psutil` / `pywin32` (Windows) or `watchdog` — Authorised local Endpoint Collector telemetry.

---

## 2. Frontend Dependencies (`frontend/package.json`)

| Package | Version | Purpose | Audit Notes |
| --- | --- | --- | --- |
| `react` / `react-dom` | `^18.3.1` | UI framework | Working. |
| `react-router-dom` | `^6.28.0` | Client routing (15 pages) | Working. |
| `@tanstack/react-query` | `^5.60.0` | Server state & caching | Working. |
| `@xyflow/react` | `^12.3.5` | Investigation correlation graph | Working. |
| `recharts` | `^2.13.3` | Overview & Reports charts | Working. |
| `lucide-react` | `^0.460.0` | Icons | Working. |
| `tailwindcss` / `vite` / `typescript` | `3.4` / `5.4` / `5.6` | Styling & build | `tsc -b && vite build` passes cleanly. |

---

## 3. Infrastructure & Resource Fit
- **Database:** SQLite (`eri.db`) fits single-laptop development; `DATABASE_URL` supports PostgreSQL for multi-user deployment.
- **No Heavyweight Bloat:** No Kafka, Redis, Kubernetes, or mandatory GPU dependencies exist.
