# ERI Controlled Demonstration Runbook

This runbook uses a local, authorized workspace and safe sample inputs. No default credentials are provided.

## Preparation

1. Follow [Zero-to-Run](ERI_ZERO_TO_RUN_GUIDE.md).
2. Set up the platform owner. For a single-workspace demo, assign local collection to `ORG-PLATFORM`; otherwise create/approve an organization and use its ID.
3. Start backend and frontend. Verify `/health` and the source-health page.
4. Confirm the monitored directory and `AUTO_COLLECTOR_INTERVAL_SECONDS`. Keep IMAP/Gmail disconnected unless you have an authorized test mailbox.
5. Prepare a harmless `.eml` or `.txt` under your control. If using a message, include a small benign text attachment. Never use live malware or real private mail.

## Presentation sequence

| Step | Page/action | What to explain |
| --- | --- | --- |
| 1 | Dashboard | Show current workspace and persisted counts. Empty results mean no event was found in the configured data, not that the whole device is safe. |
| 2 | Data Sources | Point out which sources are configured, their last heartbeat, and any missing credentials/permissions. |
| 3 | Email Agent | Show the email analysis form; explain that manual input is optional when a configured folder/mailbox collector supplies an `.eml`. |
| 4 | File Agent | Explain static inspection and quarantine storage; files are not executed, and there is no dynamic sandbox by default. |
| 5 | Network and Log Agents | Show that each analyzes metadata/events it receives; neither independently scans the whole network/device. |
| 6 | Automatic folder pickup | Place the safe sample in the configured monitored folder, not the web upload form. Wait one or more collection intervals and refresh the evidence/investigation view. |
| 7 | Investigation | Follow the recorded tasks, agent handoffs, findings, provenance, and any skipped/failed follow-up. Do not promise every sample will trigger all four agents. |
| 8 | Incident and response | Explain correlation and risk as triage signals. Show response proposals/dry-run only; no real isolation/blocking occurs. |
| 9 | Limitations | State the exact configured sources and local permissions. Use recorded replay only if labeled as recorded/demo data. |

## Presentation script

> “ERI is a local-first investigation prototype. It accepts information from specific configured sources, sends it to specialist Email, File, Network, or Log analyzers, and records the Coordinator’s tasks and evidence. I will demonstrate a safe message arriving in a monitored folder without using the website upload button. This proves automatic pickup for this configured folder only; it does not mean ERI scans every file or the entire laptop. Any missing source or permission is shown as a limitation, and response actions are demonstrations rather than live containment.”

## Fallback

If the live source is not configured or does not produce an event, do not claim it worked. Show the source-health error and, if useful, load an explicitly labeled recorded scenario through the replay feature. Keep live and replay evidence separate in narration.
