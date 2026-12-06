# ERI — Evidence-Based Risk Intelligence

ERI is a local-first cybersecurity triage and investigation project. Four specialist analyzers inspect email, files, network metadata, and endpoint logs; a Coordinator records agent handoffs, correlates findings, and persists investigations and evidence.

> **Scope:** ERI is an academic prototype, not an EDR, antivirus replacement, or production-ready security product. It does not scan an entire computer or network. Automatic collection is limited to the configured mailbox, folders, host telemetry, or authenticated endpoint collectors. See [known limitations](docs/ERI_KNOWN_LIMITATIONS.md).

## What is implemented

- Email analysis for submitted messages and configured mailbox sources; extracted attachments can be handed to the File Agent.
- Static file triage (hashes, file-type checks, curated patterns, archive inspection); files are not executed.
- Network metadata analysis and bounded correlation—not packet capture; IP reputation is not assessed without a configured live provider.
- Log analysis for supplied or collected Windows event records.
- Sequential Coordinator workflows, persisted findings, investigations, evidence, and agent communication records.
- Organization-scoped access and platform-owner onboarding, with optional read-only Gmail OAuth polling.
- A React dashboard and local background collectors for explicitly configured sources.

Finding labels distinguish live ingestion, manual submissions, recorded scenarios, and simulated data. A successful application start does not imply a source is connected or collecting.

## Requirements

- Windows 10/11 (the local collector includes Windows-specific telemetry); Python 3.11+; Node.js 18+ and npm.
- PowerShell for the Windows collector.
- Optional: Google OAuth client for Gmail; SMTP provider for email verification; administrator/Sysmon configuration for additional Windows event coverage.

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
- `ERI_LOCAL_DATA_ORGANISATION_ID` only after that organization exists. For a single-workspace demonstration, set it to `ORG-PLATFORM`; otherwise use the organization ID created through the approval workflow.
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
| Folder watcher | New/changed files and `.eml` files in `MONITORED_FOLDER_PATH` and the backend collector inbox; optionally Downloads when explicitly enabled | Configured paths only; no full-disk scan |
| IMAP poller | Unseen messages using read-only fetch | Requires `IMAP_USER` / `IMAP_PASSWORD`; it does not move or quarantine mail in the provider |
| Gmail OAuth | Read-only Gmail messages after explicit OAuth consent | Requires Google OAuth configuration and token-encryption key |
| Host network snapshot | Local interfaces, active TCP connection metadata, and available DNS cache | Not PCAP, router-wide, or other-device monitoring |
| Windows event collector | Selected Security/Sysmon records when available, plus removable-drive presence | Windows only; Security/Sysmon visibility depends on policy and permissions |
| Standalone endpoint collector | Authenticated host heartbeat, selected Windows events, and TCP metadata | Must be separately configured and run; use HTTPS off localhost |

New `.eml` files can trigger Email → File (attachments) → bounded Network/Log follow-up tasks. Email/file domains remain indicators, not proof of a connection; follow-ups analyze actual related telemetry and report missing data when no flow/DNS or endpoint record is available. Other sources run only the applicable analyzers and Coordinator workflows. Check source health in the UI; a missing organization mapping, credentials, permissions, or source can prevent collection.

### Optional Gmail configuration

Create a Google OAuth client with the callback URL in `GMAIL_OAUTH_REDIRECT_URI`, configure `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, and generate a Fernet key for `GMAIL_TOKEN_ENCRYPTION_KEY`:

```powershell
backend\.venv\Scripts\python.exe -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Connect Gmail from the platform-owner console and grant the requested read-only scope. Polling is bounded by `GMAIL_MAX_MESSAGES_PER_POLL` and starts from the Gmail history cursor; ERI does not import the mailbox's entire past or modify messages.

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
- [Architecture](docs/ERI_FINAL_ARCHITECTURE.md) and [operational model](docs/OPERATIONAL_MODEL.md)
- [Limitations and external requirements](docs/ERI_KNOWN_LIMITATIONS.md)
- [Zero-to-run guide](docs/ERI_ZERO_TO_RUN_GUIDE.md)
- [Demo runbook](docs/ERI_DEMO_RUNBOOK.md), [screen-by-screen demo](docs/ERI_SCREEN_BY_SCREEN_DEMO.md), and [failure recovery](docs/ERI_DEMO_FAILURE_RECOVERY.md)
- [Viva question bank](docs/ERI_VIVA_QUESTION_BANK.md) and [technical explanation](docs/ERI_TECHNICAL_EXPLANATION.md)
