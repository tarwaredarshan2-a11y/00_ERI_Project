# ERI Step-by-Step Presentation Guide

Follow this guide with the more detailed [Demo Runbook](docs/ERI_DEMO_RUNBOOK.md). There are no built-in credentials: configure the platform owner in `.env` first. Do not delete the database as a routine demo reset; use an explicitly labeled recorded scenario if a clean live workspace is not available.

## Before the presentation

1. Follow [Zero-to-Run](docs/ERI_ZERO_TO_RUN_GUIDE.md).
2. Ensure `PLATFORM_OWNER_EMAIL` and `PLATFORM_OWNER_PASSWORD` are configured; set a private `SECRET_KEY`.
3. `ERI_LOCAL_DATA_ORGANISATION_ID` is optional when `PLATFORM_OWNER_EMAIL` is set (automatically scopes local collectors to `ORG-PLATFORM`), or set it explicitly to an approved organization ID.
4. Start the backend and frontend (`.\start_eri.ps1` from repo root) and confirm `/health` responds.
5. In **Data Sources** (`/integrations`), check that `Drop-Folder & Monitored Directory`, `IMAP Live Email Poller`, `Host TCP Socket Snapshot`, and `Windows Event Log Collector` are `Active` / `ready`.
6. Optionally enable `WATCH_DOWNLOADS_FOLDER=true` (and set `DOWNLOADS_FOLDER_PATH` if your browser saves to OneDrive Downloads) to scan live downloads automatically.

## 1. Opening and dashboard

Sign in using the owner credentials you set in `.env`, then open the dashboard.

**Say:** “ERI is Evidence-Based Risk Intelligence. It is an academic investigation prototype that connects evidence from explicitly configured sources. An empty dashboard means no matching event is stored in this workspace; it does not prove that the entire device is safe.”

## 2. Data-source health

Open **Data Sources**. Point out configuration, last heartbeat, permissions, and any error. Do not call a source live unless it shows recent successful collection.

**Say:** “The backend can collect automatically, but only from configured folders, mailbox accounts, local host telemetry, or endpoint collectors. This is not a full-disk or whole-network scanner.”

## 3. Four specialists

Visit Email, File, Network, and Log:

- **Email:** parses supplied email, derives indicators, and extracts attachment bytes.
- **File:** performs static inspection and hashing; it never runs the file.
- **Network:** evaluates supplied connection/domain metadata, not raw network packets.
- **Log:** evaluates supplied or collected event records; coverage depends on installed channels and permissions.

**Say:** “Agents focus on separate evidence types. The Coordinator decides whether a follow-up task is justified and records the result.”

## 4. Automatic folder pickup

Copy the safe sample into the exact configured monitored directory. Do not use the website upload button. Wait at least one collection interval, then refresh **Evidence** or **Investigations**.

**Say:** “This demonstrates automatic pickup from this specific folder while the backend is running. It does not mean ERI scans every folder or every mailbox.”

## 5. Investigation and response

Open the investigation created by the sample. Show the triggering evidence, agent tasks, any handoffs, the findings, and their provenance. If a specialist did not run, explain the risk gate or unavailable input rather than implying it did.

Show correlation and risk as analyst triage. Response actions are proposals/dry-runs; do not claim that ERI blocked a domain, isolated a device, or quarantined a provider email.

## 6. Close honestly

State which sources were actually configured and tested. If you use replay data, label it “recorded demo data.” Keep the [Known Limitations](docs/ERI_KNOWN_LIMITATIONS.md) page ready for questions.
