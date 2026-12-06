# ERI Zero-to-Run Guide (Windows)

This guide starts the local application without relying on demo credentials. It does not configure a live email provider or claim full-device monitoring.

## 1. Prerequisites and install

Install Python 3.11+, Node.js 18+, and npm. From the repository root in PowerShell:

```powershell
Copy-Item .env.example .env
python -m venv backend\.venv
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
Set-Location frontend
npm install
Set-Location ..
```

## 2. Configure first owner and local data

Edit the root `.env`:

1. Set `PLATFORM_OWNER_EMAIL` and `PLATFORM_OWNER_PASSWORD` (minimum 12 characters).
2. Set `SECRET_KEY` to a generated, private value. Keep `.env` out of Git.
3. Keep `ERI_SEED_DEMO_DATA=false` for an empty live workspace.
4. `ERI_LOCAL_DATA_ORGANISATION_ID` is optional: when left blank and `PLATFORM_OWNER_EMAIL` is set, background local collectors automatically scope to `ORG-PLATFORM`. Set it explicitly to assign local telemetry to another approved organization.
5. To poll folders, set `MONITORED_FOLDER_PATH` and keep `AUTO_COLLECTOR_ENABLED=true`. Downloads watching is opt-in (`WATCH_DOWNLOADS_FOLDER=true`).

Optional sources have separate setup requirements: IMAP credentials, Google OAuth client plus token-encryption key (connectable from `/integrations` or `/platform-owner`), SMTP, Windows/Sysmon permissions, or a separately installed endpoint collector. Leave unconfigured sources disabled/unconnected and report that honestly.

## 3. Start backend and frontend

Terminal 1:

```powershell
Set-Location backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Terminal 2:

```powershell
Set-Location frontend
npm run dev
```

Open `http://localhost:5173`. Sign in with the owner email/password set in `.env`. Backend health: `http://127.0.0.1:8000/health`; API docs: `http://127.0.0.1:8000/docs`.

## 4. Verify before presenting

- Confirm backend health returns HTTP 200.
- Confirm the intended workspace is selected and source-health timestamps update.
- Add one harmless test `.eml` or text file to the configured monitored directory; do not use a file that executes code.
- Wait at least one configured collection interval and verify the evidence/provenance in the UI.
- If no result appears, inspect organization mapping, collector health, file path, permissions, and backend logs. Do not describe a stale or empty source as healthy.

For detailed demo narration and fallback steps, see [Demo Runbook](ERI_DEMO_RUNBOOK.md) and [Failure Recovery](ERI_DEMO_FAILURE_RECOVERY.md).
