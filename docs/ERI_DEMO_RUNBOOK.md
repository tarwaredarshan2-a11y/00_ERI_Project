# ERI Final Demonstration Runbook

## 1. Clean Reset & Startup (60 Seconds)
1. *(Optional clean Live Mode reset — never deletes source code)*:
   ```powershell
   Remove-Item -ErrorAction SilentlyContinue backend\eri.db
   ```
2. Start Backend + Frontend:
   ```powershell
   .\start_eri.ps1
   ```
3. Open `http://localhost:5173` and sign in as `admin@eri-sec.local` / `ERI-Admin-2026!`.

## 2. Step-by-Step Verified Demo Sequence

| Step | Route | Action | Expected Output |
| :--- | :--- | :--- | :--- |
| 1 | `/login` | Sign in with `admin@eri-sec.local` | Authenticated redirect to `/` (`Dashboard`). |
| 2 | `/` | Inspect KPIs & **Live Event Stream** | `System status: Monitoring`, `LIVE DATA` badge, `0` fake incidents on fresh Live DB. |
| 3 | `/integrations` | Inspect **Live Data Source Health** | Honest status for Drop-Folder, `netstat`/DNS, Windows Event Log, and IMAP (`not_configured` if `.env` unset). |
| 4 | `/agents/email` | Click **Analyse Email** (or upload `.eml`) | 4-module score, `QUARANTINE` verdict, auto File attachment scan. |
| 5 | `/agents/file` | Upload a `.pdf` or `.txt` → **Inspect File** | UUID quarantine, SHA-256, magic-byte check, YARA-style rules. |
| 6 | `/agents/network` | Click **Analyse Network Events** | 7-step investigation trace + MITRE ATT&CK tags + triggers Log check. |
| 7 | `/agents/log` | Click **Analyse Log Events** | Sigma process-lineage detection (`winword.exe -> powershell.exe`). |
| 8 | *(Live Auto)* | Drop a `.eml` with attachment into `backend/ERI-Monitored/` | Within `30s`, background collector detects it automatically and creates an Investigation + Incident. |
| 9 | `/agent-network` | Select the Investigation | 4-Stage Pipeline Cards + Cyber Situation Graph (solid observed vs. dashed inferred) + 5-Axis Radar + Swimlane Timeline. |
| 10 | `/investigations` | Inspect Tasks & Proposals | Shows `approved`, `deduplicated`, `skipped_invalid`, `skipped_limit` decisions and Completion checks. |
| 11 | `/incidents` | Open generated Incident | Transparent Risk breakdown, Observed vs. Inferred explanations, **Response Approval** (RBAC + dry-run), and 13-section Report export. |
| 12 | `/correlations` | Open **Correlation Explorer** | Org-isolated interactive entity graph. |

## 3. Fallback (If Needed)
- Click **Load Scenario Replay (Demo)** on `/` (`POST /api/replay/load`) to load recorded `INC-2026-001..003` without affecting live collection.
