# ERI Viva Question Bank

### 1. What is ERI?
ERI is an academic cybersecurity investigation prototype that analyzes evidence from configured sources and coordinates specialist Email, File, Network, and Log analyzers.

### 2. Does it scan a complete computer?
No. It can monitor configured folders and selected host telemetry while enabled. It does not inspect every drive, process, file, or network packet.

### 3. Does it automatically scan email?
Only when an IMAP account or Gmail OAuth connection is explicitly configured and authorized, or when an `.eml` arrives in a monitored folder. It does not connect to every email account by default.

### 4. What is the Coordinator's role?
The Coordinator validates bounded follow-up tasks, dispatches appropriate analyzers, records outcomes, and correlates evidence. Agents do not autonomously call one another.

### 5. Does every investigation use all four agents?
No. It depends on the input source, evidence, risk gates, time limits, and available telemetry. Explain the tasks actually shown in the investigation.

### 6. Does the File Agent remove malware?
No. It performs static checks and stores files in the configured quarantine area. It does not execute files, provide dynamic detonation, or replace antivirus.

### 7. How does network monitoring work?
Local collectors can report host connection/DNS metadata, and the API accepts supported network records. This is not full packet capture or router-wide surveillance.

### 8. What does the Log Agent detect?
It applies rules to event records it receives. Windows coverage depends on available channels, event policy, privileges, and optional Sysmon configuration.

### 9. Are risk scores probabilities?
No. They are rule-based triage values and should not be interpreted as calibrated probability.

### 10. Can ERI block a malicious host or quarantine an email?
Not by default. Response actions are proposals or dry-runs; no live endpoint, firewall, or mail-provider containment adapter is connected.

### 11. How is data stored?
The backend uses SQLAlchemy models and SQLite by default. Records are organization-scoped where implemented; backups, production retention, and PostgreSQL operations need separate validation.

### 12. What is replay data?
An explicitly loaded recorded/synthetic scenario for demonstration. It is not live telemetry and should be labeled accordingly.

### 13. What prevents a false “safe” result?
ERI should report source health, evidence provenance, and limitations; however, a rule-based prototype can still miss threats. No finding is not proof of safety.

### 14. What must happen before production?
Independent security/RBAC review, HTTPS and secret management, tested external integrations, upload and rate-limit hardening, backup/retention, monitoring, and validated response/rollback workflows.
