# ERI Viva and Presentation Guide

This guide is aligned with the current project. For exact startup steps, see [README](README.md); for the screen-by-screen sequence, see [Demo Runbook](docs/ERI_DEMO_RUNBOOK.md).

## 60-second introduction

> “ERI is Evidence-Based Risk Intelligence, an academic cybersecurity investigation prototype. It has specialist Email, File, Network, and Log analyzers coordinated by a central service. ERI correlates findings from configured sources and stores the investigation so an analyst can review what was observed, what was inferred, and what data was missing. It is not antivirus, EDR, a full-device scanner, or an automatic containment product.”

## Explain the workflow

1. A configured source provides an email, file, network metadata, or endpoint record.
2. The relevant specialist analyzer produces a structured finding.
3. The Coordinator may validate and dispatch bounded follow-up work.
4. Findings and tasks are persisted and correlated into investigation/incident views.
5. An analyst reviews the evidence and any response proposal.

The sequence depends on the source, risk gates, time limits, and available telemetry. Do not promise that every event invokes all four agents.

## Specialist agents (simple explanation)

- **Email Agent:** identifies suspicious indicators in a supplied email and extracts attachments. Header claims are not independently verified by ERI.
- **File Agent:** hashes and statically inspects bytes. It does not execute files or replace an antivirus scanner.
- **Network Agent:** executes a bounded 7-step PDAO investigation on connection/domain metadata (detecting C2 beacons, port-445/multi-port scans, and DNS DGA entropy, and producing an exportable `soc_report`). It does not capture raw encrypted packet payloads or monitor other hotspot devices without gateway/Zeek telemetry.
- **Log Agent:** collects available Windows `Application`, `System`, `Windows Defender`, `Security` (when elevated), `Sysmon`, and USB `DriveType=2` events, and evaluates process-lineage/auth rules. It cannot infer events that were never collected.

## Common viva questions

**Does ERI scan the whole laptop automatically?**
No. It automatically checks configured folders and enabled sources. Windows, email, network, and endpoint coverage each have separate limits and permissions.

**Does it read email without uploading?**
It can poll a configured read-only IMAP mailbox or an explicitly connected Gmail account. Both require credentials/consent. It does not automatically connect to every mailbox and does not quarantine mail inside Gmail/Outlook.

**How does the Network Agent scan?**
It analyzes the network metadata ERI receives, such as local active TCP connections, DNS information, or supported Zeek records. It does not perform packet capture or monitor other devices by default.

**What does the Log Agent do?**
It applies rules to endpoint event records. Windows event availability depends on the selected log channels, policy, permissions, and Sysmon setup. No event is not proof of no attack.

**Is this a multi-agent system?**
Yes. All four specialist agents collaborate dynamically across all 11 multi-agent combinations (`E+F` through `E+F+N+L`) through the `InvestigationSupervisor` Coordinator, which supports parallel same-depth wave execution, shared org-scoped investigation context, verification outcomes, contradiction tracking, and bounded guardrails.

**Does it stop attacks?**
No live blocking or endpoint isolation is connected by default. Response actions are proposals or dry-runs for analyst review.

**Are risk scores probabilities?**
No. They are deterministic triage scores, not calibrated probabilities that an incident is malicious.

**Is every result real?**
No. Results can come from live collection, manual submission, recorded replay, or simulated fixtures. Check the provenance label before presenting a result.

**What is needed for real-world deployment?**
Security review, verified RBAC, HTTPS, managed secrets, tested data-source integrations, reliable backups/retention, alerting, monitored collectors, and actual response adapters with approvals and rollback. ERI is not production-ready on the basis of a demonstration.

## Safe presentation routine

1. Start ERI using the environment values you configured.
2. Show the dashboard and source-health statuses.
3. Place a harmless `.eml` or `.txt` file in the configured folder and wait for collection.
4. Follow the persisted finding through the investigation and Coordinator tasks.
5. Explain what ERI did not observe.
6. If live collection is unavailable, use recorded replay and label it clearly.


---

## ERI-X Viva & Architecture Positioning

**One-line honest summary:**
> *ERI-X is an evidence-aware, deterministic, multi-agent cybersecurity investigation prototype with cross-domain relationship validation, uncertainty assessment, competing hypotheses, gap-driven task dispatch, and scenario-based evaluation.*

### Key ERI-X Defense Points
1. **Why not correlate everything that happens within 1 hour?** Temporal proximity alone (`TEMPORALLY_ASSOCIATED`), domain-only mentions (`MENTIONED_DOMAIN`), and user-only matches (`ASSOCIATED_WITH_USER`) are explicitly kept `WEAK` so ERI-X never fabricates causation without device/process/network provenance.
2. **How does ERI-X handle missing telemetry?** `gap_detector.py` distinguishes `SOURCE_NOT_APPLICABLE` from `COLLECTOR_OFFLINE` and `COLLECTION_DELAYED`, and `hypothesis_engine.py` outputs `insufficient_evidence` or `undetermined` rather than forcing an attack or benign verdict.
3. **What did the 18-scenario evaluation show?** Across 18 controlled scenarios (`S01`–`S18`, [docs/ERI_X_EVALUATION_REPORT.md](docs/ERI_X_EVALUATION_REPORT.md)), ERI-X Full reduced incident FPR from `0.875` (naive correlation) and `0.625` (individual agents) to `0.375`, achieved `0.792` relationship precision (`0.826` recall, `0.809` F1), and detected open telemetry gaps in `17/18` (`0.944`) outage scenarios (with `S08` being file-only where endpoint logs are `SOURCE_NOT_APPLICABLE`).
