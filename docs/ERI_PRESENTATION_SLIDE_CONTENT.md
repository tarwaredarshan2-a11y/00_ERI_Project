# ERI Academic Presentation Outline

Use these slides as a truthful summary of the current prototype. Do not add claims of whole-device scanning, production readiness, live containment, or untested provider connectivity.

## Slide 1 — Title and scope

- ERI — Evidence-Based Risk Intelligence
- Local-first academic investigation prototype
- Four analyzers coordinated over configured sources

## Slide 2 — Problem

- Security evidence can be spread across email, files, network metadata, and endpoint events.
- Analysts need an explainable way to relate findings without pretending missing data was checked.

## Slide 3 — Architecture

- Configured/manual source → specialist analyzer → Coordinator → persisted evidence/investigation → analyst review.
- Show the diagram in [Final Architecture](ERI_FINAL_ARCHITECTURE.md).

## Slide 4 — Specialist agents

- Email: message parsing and attachment extraction.
- File: static hashing and file checks.
- Network: metadata heuristics.
- Log: event-record rules.

## Slide 5 — Coordinator

- Bounded proposal validation and task dispatch.
- Agent outcomes and handoffs are recorded.
- The set of agents depends on evidence, gates, and source availability.

## Slide 6 — Automatic collection

- Configured folders and optional IMAP/Gmail.
- Local network metadata and selected Windows event records.
- Separate authenticated endpoint collector.
- Explicitly state that ERI does not scan the whole device or capture all network traffic.

## Slide 7 — Persistence and investigation

- Findings, evidence references, tasks, source health, and incidents are stored.
- Show source provenance and observed versus inferred relationships.

## Slide 8 — Demo

- Demonstrate a harmless file or email arriving in a configured folder without web upload.
- Follow the event into evidence and investigation views.
- Label replay data if live collection is unavailable.

## Slide 9 — Security, limits, and future work

- Present current authentication/onboarding and tenant-scoping design.
- Explain static-only file checks, no live containment, optional provider credentials, and Windows permissions.
- Future work: independent security review, verified RBAC, production monitoring/retention, live integrations, and validated response adapters.

## Slide 10 — Conclusion

- ERI demonstrates explainable, Coordinator-managed triage for configured input sources.
- It is suitable for supervised academic demonstration, not yet a production security boundary.
