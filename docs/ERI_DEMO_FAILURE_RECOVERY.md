# ERI Demo Timing and Failure Recovery

Use the [Zero-to-Run Guide](ERI_ZERO_TO_RUN_GUIDE.md) and [Demo Runbook](ERI_DEMO_RUNBOOK.md). Do not use hardcoded credentials or delete the database to recover from a demo problem.

## 5-minute demonstration

1. Show login and dashboard (45 seconds).
2. Show source-health page and explain configured versus unavailable sources (45 seconds).
3. Show the four specialists (90 seconds).
4. Place a safe sample in the configured folder and wait for one or more intervals (60 seconds).
5. Follow the result into the investigation and explain the response proposal/limitations (60 seconds).

## 10-minute demonstration

Add a short explanation of Coordinator task handoffs, persisted evidence, correlation, risk, and provenance. Do not claim that every event automatically invokes every agent.

## Recovery table

| Problem | Safe action |
| --- | --- |
| Backend fails to start | Read the terminal error, confirm `.env` and backend virtual environment, and verify whether port 8000 is already in use. |
| Frontend fails to start | Run `npm install` in `frontend`, then `npm run dev`. |
| Login fails | Confirm the owner values in `.env`, restart the backend after configuration changes, and use the exact email/password you set. |
| No automatic file event | Confirm the monitored path, organization ID, backend collector status, file stability/size, and collection interval. Inspect backend logs. |
| Gmail/IMAP is unavailable | Show the unconfigured or error state. Do not substitute claims of live mailbox scanning. |
| Windows event access is limited | Show the permission/error status. Do not describe empty logs as a clean endpoint. |
| No investigation appears | Explain the source-specific risk gate, verify the evidence record, and use a labeled replay fallback only if appropriate. |
| Backend or database error | Stop the demo and preserve the database. Back up files before any repair; never delete `eri.db` without explicit approval and a confirmed backup. |
| Live demo cannot proceed | Switch to a clearly labeled recorded scenario and state that it is not live telemetry. |
