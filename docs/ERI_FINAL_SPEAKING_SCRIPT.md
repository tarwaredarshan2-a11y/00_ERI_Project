# ERI — Final Presenter Speaking Script (Natural Spoken English)

Use this script as your end-to-end voiceover during the demonstration.

---

### 1. Opening & Dashboard (`/`)
> *"Good morning/afternoon everyone. Today I am presenting **ERI — Evidence-Based Risk Intelligence**, a local-first, coordinated multi-agent cybersecurity investigation platform.*
>
> *In real organisations, spam filters, antivirus tools, and firewalls work in silos. They produce isolated alerts, leaving analysts to manually connect the dots across email, files, network traffic, and endpoint logs. ERI solves this by sitting above those tools as an **explainable multi-agent investigation and correlation layer**.*
>
> *Notice on our Dashboard that ERI starts in **Live Mode** with zero pre-seeded fake incidents, four active specialist agents, and our actual local machine registered as a monitored endpoint. Zero incidents simply means no threats have been observed in the current telemetry yet—never that the environment is guaranteed safe."*

---

### 2. Four Specialist Agents (`/agents/email`, `/file`, `/network`, `/log`)
> *"ERI divides analysis across four specialist agents, each emitting a strict, provenance-backed `FindingSchema`.*
> - *First, the **Email Agent** analyzes headers, sender alignment, URLs, social-engineering content, and extracts attachment bytes.*
> - *Second, the **File Agent** quarantines files under a random UUID—never executing them—computes SHA-256, checks magic bytes against extensions, and runs YARA-style rules.*
> - *Third, the **Network Agent** runs a bounded 7-step loop across 9 tools—checking DNS entropy, C2 ports, beaconing, and MITRE ATT&CK context.*
> - *Fourth, the **Log Analysis Agent** inspects endpoint process lineage, encoded PowerShell, authentication sequences, and removable USB drive activity."*

---

### 3. Live Background Detection & Coordinator Collaboration (`/integrations`, `/agent-network`, `/investigations`)
> *"What makes ERI different from four separate scanners is the **ERI Coordinator (`InvestigationSupervisor`)**.*
>
> *I will now drop a real `.eml` phishing email with a suspicious PDF attachment into our monitored folder `ERI-Monitored/`—without clicking any upload button. Within 30 seconds, our non-blocking background collector detects the file, hashes it with SHA-256 to prevent duplicates, and starts an investigation.*
>
> *On the **Agent Network** page, you can see the Coordinator in action: Email Agent analyzes the email, proposes File Agent for the attachment and Network Agent for the external domain. Our `TaskValidator` checks permissions, duplicates, cycles, and depth limits before `TaskDispatcher` runs them. Solid blue edges show executed, observed handoffs; dashed amber edges show proposed or inferred paths. Below, the Swimlane Timeline and 5-Axis Risk Radar summarize coverage across all agents."*

---

### 4. Correlation, Risk, Approval & Conclusion (`/correlations`, `/incidents/:id`)
> *"In **Correlation Explorer**, findings sharing domains, file hashes, users, IPs, or devices within 24 hours are linked—clearly distinguishing **observed** facts from **inferred** associations, because temporal proximity alone never proves causation.*
>
> *In **Incident Details**, our deterministic Risk Engine separates **Severity**, **Confidence**, and **Risk Score**, suppressing duplicate evidence so repeated alerts cannot inflate risk. High-impact response actions require `admin` RBAC approval, run in **dry-run mode** by default, and can reopen the incident if verification fails—and we can export a complete 13-section Markdown or JSON report.*
>
> *To conclude, ERI is a verified, persistence-backed Mini-SOC release candidate (`31/31` backend tests passing, clean TypeScript build) with honest reporting of external dependencies like IMAP credentials and elevated Windows Security logs. Thank you—I am ready for your questions."*
