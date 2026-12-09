# ERI — Evidence-Based Risk Intelligence

ERI is a local-first cybersecurity triage and investigation project. Four specialist analyzers inspect email, files, network metadata, and endpoint logs; a Coordinator records agent handoffs, correlates findings, and persists investigations and evidence.

> **Scope:** ERI is an academic prototype, not an EDR, antivirus replacement, or production-ready security product. It does not scan an entire computer or network. Automatic collection is limited to the configured mailbox, folders, host telemetry, or authenticated endpoint collectors. See [known limitations](docs/ERI_KNOWN_LIMITATIONS.md).

## What is implemented

- **Email Security Agent:** Analyses live IMAP/Gmail or submitted `.eml` messages; inspects sender, Reply-To, headers, `Authentication-Results`, URLs, and BEC indicators; extracts attachments to File Agent, external domains to Network Agent, and endpoint corroboration to Log Agent.
- **File Security Agent:** Static-only triage (SHA-256, magic-byte validation, YARA-style signatures, archive inspection, quarantine storage); extracts embedded URLs to Network Agent and requests Log Agent verification when relevant; files are never executed.
- **Network Security Agent:** Bounded 7-step PDAO investigation loop (`Perception -> Decision -> Action -> Observation -> Reassessment`), C2 beaconing, rapid SMB port-445 / multi-port reconnaissance detection, Shannon entropy DNS analysis, `soc_report` JSON export, and preset/custom investigation UI (`C2 Beaconing`, `Port Scanning`, `Normal Traffic`, `Custom JSON`). Metadata-only; IP reputation requires a configured provider.
- **Log Analysis Agent:** Analyses collected Windows `Application`, `System`, `Windows Defender`, `Security` (subject to elevation), `Sysmon`, USB `DriveType=2` presence, and process-lineage sequences (`winword.exe -> powershell.exe`), with USB drive summaries surfaced directly in findings.
- **Dynamic Multi-Agent Coordinator (`InvestigationSupervisor`):** Dynamically orchestrates all **11 multi-agent combinations** (`E+F`, `E+N`, `E+L`, `F+N`, `F+L`, `N+L`, `E+F+N`, `E+F+L`, `E+N+L`, `F+N+L`, `E+F+N+L`), executes same-depth independent tasks in **parallel waves** (`ThreadPoolExecutor`), shares org-scoped investigation memory (`AgentContext`), tracks explicit verification outcomes and contradictions (`telemetry_verification_gap`), and exposes persisted metrics via `GET /api/investigations/metrics`.
- **Multi-Tenant Platform & Live UI:** Organization-scoped access, OTP verification + owner approval, multi-tenant read-only Gmail OAuth (`/integrations` & `/platform-owner`), `LIVE` / `MANUAL` origin badges, IST (`Asia/Kolkata`) timestamps, and live background collectors.

Finding labels distinguish live ingestion, manual submissions, recorded scenarios, and simulated data. A successful application start does not imply a source is connected or collecting.

## Requirements & Stack Versions

- **OS & Runtime:** Windows 10/11 (PowerShell for Windows collectors), Python 3.11+ (tested on Python 3.14), Node.js 18+ and npm.
- **Backend ([backend/requirements.txt](backend/requirements.txt)):** FastAPI `0.165.0`, Uvicorn `0.55.0`, SQLAlchemy `2.1.9`, Pydantic `2.14.4`, `httpx` `0.29.0`, `cryptography` `51.0.1`, `pytest` `9.2.0`.
- **Frontend ([frontend/package.json](frontend/package.json)):** React `18.3.1`, TypeScript `5.6.3`, Vite `5.4.11`, `@tanstack/react-query` `^5.60.0`, `@xyflow/react` `^12.3.5`, `recharts` `^2.13.3`, Tailwind CSS `^3.4.15`.
- **Optional external integrations:** Google Cloud OAuth client for Gmail; SMTP provider for email verification; Administrator/Sysmon configuration for elevated Windows Security/Sysmon event channels.

## First-time setup (PowerShell)

From the repository root:

```powershell
Copy-Item .env.example .env
python -m venv backend\.venv
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
Set-Location frontend
npm install
Set-Location ..
```

Edit `.env` before starting. Set:

- `PLATFORM_OWNER_EMAIL` and `PLATFORM_OWNER_PASSWORD` (at least 12 characters) to bootstrap the platform-owner account.
- `SECRET_KEY` to a unique random secret. For example:
  `python -c "import secrets; print(secrets.token_urlsafe(48))"`
- `ERI_LOCAL_DATA_ORGANISATION_ID`: Optional. When omitted and `PLATFORM_OWNER_EMAIL` is set, background local collectors automatically scope host/folder/network telemetry to the owner's isolated `ORG-PLATFORM` workspace. Set this explicitly to assign local collector telemetry to a specific approved organization ID.
- Leave `ERI_SEED_DEMO_DATA=false` for an empty, live-first workspace. Use `true` only when you intentionally want the recorded demo dataset.

Do not commit `.env`, OAuth credentials, mailbox passwords, or collector tokens.

## Run the application

Start the backend in one PowerShell terminal:

```powershell
Set-Location backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Start the frontend in another:

```powershell
Set-Location frontend
npm run dev
```

Open `http://localhost:5173`. Sign in with the platform-owner email and password configured above. API documentation is at `http://127.0.0.1:8000/docs`; the backend health endpoint is `http://127.0.0.1:8000/health`.

To create a separate organization workspace, submit an access request and complete the configured verification/owner-approval flow. Do not expect demo analyst accounts to exist on a fresh install.

## Automatic collection: exact scope

With `AUTO_COLLECTOR_ENABLED=true`, the backend runs configured collection cycles at `AUTO_COLLECTOR_INTERVAL_SECONDS`:

| Source | What ERI reads | Requirement / limit |
| --- | --- | --- |
| Folder watcher | New/changed files and `.eml` files in `MONITORED_FOLDER_PATH`, `collector_inbox/`, and `DOWNLOADS_FOLDER_PATH` when `WATCH_DOWNLOADS_FOLDER=true` (ignores `.db`/`.sqlite`/partial files) | Configured paths only; no full-disk scan |
| IMAP poller | Unseen messages using read-only fetch | Requires `IMAP_USER` / `IMAP_PASSWORD`; it does not move or quarantine mail in the provider |
| Gmail OAuth | Read-only Gmail messages after explicit OAuth consent (`gmail.readonly`), isolated per user and organization | Requires `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GMAIL_TOKEN_ENCRYPTION_KEY` |
| Host network snapshot | Local interfaces, default gateway, active `ESTABLISHED` TCP and UDP socket metadata, process-to-socket PID mapping, and Windows DNS cache | `local_host_telemetry` scope only; not PCAP, router-wide, or other-device hotspot monitoring |
| Windows event collector | `Application`, `System`, `Windows Defender`, `Security`, and `Sysmon` event records (as permissions allow), plus USB `DriveType=2` presence | Windows only; `Security` and `Sysmon` visibility depends on Administrator privileges and Sysmon installation |
| Standalone endpoint collector | Authenticated host heartbeat, selected Windows events, and TCP metadata | Must be separately configured and run; use HTTPS off localhost |

New `.eml` files can trigger Email → File (attachments) → bounded Network/Log follow-up tasks. Email/file domains remain indicators, not proof of a connection; follow-ups analyze actual related telemetry and report missing data when no flow/DNS or endpoint record is available. Other sources run only the applicable analyzers and Coordinator workflows. Check source health in the UI; a missing organization mapping, credentials, permissions, or source can prevent collection.

### Optional Gmail configuration

Create a Google OAuth client with the callback URL in `GMAIL_OAUTH_REDIRECT_URI`, configure `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, and generate a Fernet key for `GMAIL_TOKEN_ENCRYPTION_KEY`:

```powershell
backend\.venv\Scripts\python.exe -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Connect Gmail from **Integrations** (`/integrations`, for organisation `admin`/`analyst` users) or the **Owner Console** (`/platform-owner`, for `platform_owner`) and grant the requested `gmail.readonly` scope. Each connected mailbox is strictly isolated to its owner user and organisation. Polling is bounded by `GMAIL_MAX_MESSAGES_PER_POLL`, updates `gmail_oauth_poller` health in `/api/sources/health`, and starts from the Gmail history cursor; ERI does not import the mailbox's entire past or modify messages.

### Optional endpoint collector

Set `ERI_COLLECTOR_TOKEN` in the server `.env`, configure the same token and `ERI_API_URL` in `backend\collector\.env`, then run:

```powershell
Set-Location backend
.\.venv\Scripts\python.exe collector\eri_collector.py --once
```

Use `--interval 30` for repeated collection. The collector buffers batches locally when the server is unavailable; protect and clear that buffer using your data-handling policy.

## Tests and builds

```powershell
Set-Location backend
.\.venv\Scripts\python.exe -m compileall -q app tests collector
$testFiles = Get-ChildItem tests\test_*.py
foreach ($testFile in $testFiles) {
    .\.venv\Scripts\python.exe -m pytest $testFile.FullName -q
    if ($LASTEXITCODE -ne 0) { throw "Failed: $($testFile.Name)" }
}
Set-Location ..\frontend
npm run build
```

Run each backend test module in a separate process: the modules configure distinct SQLite test databases, and a single-process full-suite run can leave SQLAlchemy's module-level engine bound to the first database. Tests use local fixtures and recorded/synthetic inputs; they do not prove protection against real malware, live Gmail connectivity, or production readiness. Report the actual result from the current checkout rather than relying on a previously recorded test count.

## Documentation

- [Feature inventory](docs/ERI_FEATURE_INVENTORY.md)
- [Architecture](docs/ERI_FINAL_ARCHITECTURE.md), [architecture audit](docs/ARCHITECTURE_AUDIT.md), and [operational model](docs/OPERATIONAL_MODEL.md)
- [ERI-X implementation plan](docs/IMPLEMENTATION_PLAN.md)
- [Limitations and external requirements](docs/ERI_KNOWN_LIMITATIONS.md)
- [Zero-to-run guide](docs/ERI_ZERO_TO_RUN_GUIDE.md)
- [Demo runbook](docs/ERI_DEMO_RUNBOOK.md), [screen-by-screen demo](docs/ERI_SCREEN_BY_SCREEN_DEMO.md), and [failure recovery](docs/ERI_DEMO_FAILURE_RECOVERY.md)
- [Viva question bank](docs/ERI_VIVA_QUESTION_BANK.md) and [technical explanation](docs/ERI_TECHNICAL_EXPLANATION.md)

## ERI-X Capabilities (Evidence-Aware Investigation — Implemented & Tested)

- **Module 1 — Typed Evidence Relationship Validator (`backend/app/coordinator/relationship_validator.py`):** Validates `ATTACHED_TO`, `HASH_MATCH`, `EXECUTED_BY`, `CONNECTED_TO`, `OBSERVED_ON`, `TEMPORALLY_ASSOCIATED`, and `CONTRADICTED_BY` (`VALIDATED` / `WEAK` / `REJECTED`), persisting to `EvidenceRelationshipValidationRecord` and `EvidenceLinkRecord`. Temporal proximity alone never establishes causation.
- **Module 2 — Evidence Reliability & Contradiction Engine (`backend/app/coordinator/confidence_engine.py`):** Assigns 5 evidence states (`CONFIRMED`, `SUPPORTED`, `UNVERIFIED`, `CONTRADICTED`, `UNKNOWN`), detects factual conflicts (`hash_mismatch`, `incompatible_entity`, `timestamp_inconsistency`, `duplicate_evidence`, `missing_provenance`) in `EvidenceConflictRecord`, and separates detector, reliability, relationship, and coverage confidence.
- **Module 3 — Structured Evidence Gap Detector (`backend/app/coordinator/gap_detector.py`):** Inspects `CollectorHealthRecord` and investigation coverage to emit `EvidenceGapRecord`s with reason codes (`COLLECTOR_OFFLINE`, `PERMISSION_DENIED`, `SOURCE_NOT_CONNECTED`, `COLLECTION_DELAYED`, `SOURCE_NOT_APPLICABLE`).
- **Module 4 — Alternative Hypothesis Generator (`backend/app/coordinator/hypothesis_engine.py`):** Maintains competing ranked hypotheses (`EvidenceHypothesisRecord`) with supporting, contradicting, and missing evidence.
- **Module 5 — Gap-Driven Task Optimizer (`backend/app/coordinator/task_planner.py`):** Scores and recommends follow-up tasks from unresolved gaps and active hypotheses while respecting collector availability, deduplication, and safety limits.
- **Module 6 — Scenario Replay & Fault Injection (`backend/app/coordinator/scenario_engine.py`):** Replays scenarios `S01`–`S10` with non-destructive fault injection (`collector_outage`, `missing_events`, `delayed_events`, `duplicate_events`, `timestamp_skew`, `missing_identifiers`, `contradictory_observations`) and persists measured metrics in `InvestigationEvaluationRecord`.
- **APIs & UI:** Exposed via `/api/investigations/{id}/relationships|confidence|conflicts|evidence-gaps|hypotheses|optimize-tasks` and `/api/research/scenarios|evaluations`, integrated into [InvestigationWorkspace.tsx](frontend/src/pages/InvestigationWorkspace.tsx) and verified by `tests/test_eri_x_capabilities.py` (`4/4` passing).
