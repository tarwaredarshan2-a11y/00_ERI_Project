# ERI Screen-by-Screen Demonstration

Use the [Zero-to-Run Guide](ERI_ZERO_TO_RUN_GUIDE.md) first. Use the actual owner credentials configured in `.env`; there are no built-in demo logins.

## Screen 1 — Sign in and dashboard

Open `/login`, sign in, and show the dashboard. Say: “These numbers come from the selected workspace’s stored records. An empty dashboard does not prove that the entire device is safe.”

## Screen 2 — Data-source health

Open `/integrations`. Show configured/unconfigured state, last heartbeat, and errors. Say: “Automatic collection is only active for sources that are configured, authorized, and reporting recent health.”

## Screen 3 — Four specialist agents

Visit Email, File, Network, and Log pages. Explain:

- Email: parses supplied email and extracts indicators/attachments.
- File: static checks and hashing; does not execute the file.
- Network: evaluates supplied connection/domain metadata; not packet capture.
- Log: evaluates supplied endpoint event records; scope depends on OS permissions and source configuration.

## Screen 4 — Automatic pickup

Put a safe `.eml` or `.txt` sample into the configured monitored folder. Do not use the upload form. Wait for the configured interval, then refresh evidence/investigation pages. Say: “This demonstrates pickup from this configured folder, not whole-laptop scanning.”

## Screen 5 — Coordinator and investigation

Open the investigation created by the event. Show tasks, agent handoffs, findings, provenance, and any omitted/failed task. Explain that risk gates and available data determine which specialists run; do not promise a fixed four-agent chain.

## Screen 6 — Evidence, incident, and response

Show correlation and the risk explanation. Explain that observed data and inferred links differ, and correlation is not proof of causation. Response proposals are dry-run/manual review; no live containment adapter is connected.

## Screen 7 — Honest limitations

State which sources were actually configured and tested. If the demo uses replay data, label it recorded/simulated. See [Known Limitations](ERI_KNOWN_LIMITATIONS.md).
