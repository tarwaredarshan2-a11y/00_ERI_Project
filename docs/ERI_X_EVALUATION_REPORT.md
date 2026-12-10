# ERI-X Controlled Evaluation & Ablation Report

**Platform Positioning:** ERI-X is an evidence-aware, deterministic, multi-agent cybersecurity investigation prototype with cross-domain relationship validation, uncertainty assessment, competing hypotheses, gap-driven task dispatch, and scenario-based evaluation.

## 1. Experimental Setup & Dataset

- **Dataset:** 18 controlled scenarios (`S01`–`S18` in `backend/app/coordinator/scenario_engine.py`): 10 attack scenarios (phishing + execution, USB drop, C2 beaconing, credential harvesting, double-extension PowerShell, SSH/RDP brute-force, hash conflict, spearphish macro, SMB lateral movement, port scan) and 8 benign/negative-control scenarios (newsletter PDF, clean MSI, unrelated same-user events, benign admin script, domain mention without flow, CDN update, spoofed header with clean PDF, routine email + doc).
- **Ground Truth:** Exact evidence-pair relationship annotations (`expected_pair_relationships`) and scenario-level maliciousness labels (`expected_malicious`), preventing duplicate true-positive counting.
- **Fault Profile Tested:** Baseline (`fault_type="none"`) and isolated collector outage (`fault_type="collector_outage"` via `simulated_collector_states`).
- **Execution Command:**
  ```powershell
  .\backend\.venv\Scripts\python.exe -c "import json, os, sys; sys.path.insert(0, 'backend'); os.environ['DATABASE_URL']='sqlite:///backend/test_eri_x_eval.db'; import app.models.db_models; from app.database.session import Base, SessionLocal, engine; Base.metadata.drop_all(bind=engine); Base.metadata.create_all(bind=engine); from app.coordinator.scenario_engine import run_benchmark_suite; db=SessionLocal(); out=run_benchmark_suite(db, 'ORG-EVAL'); print(json.dumps({k:v for k,v in out.items() if k not in ('baseline_runs','outage_runs')}, indent=2))"
  ```

## 2. Measured Comparative & Ablation Results

| Configuration | Incident Precision | Incident Recall | Incident F1 | Incident FPR | Relationship Precision | Relationship Recall | Relationship F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Individual Agents Only** | 0.583 | 0.700 | 0.636 | 0.625 | N/A | N/A | N/A |
| **Naive Unvalidated Correlation** | 0.533 | 0.800 | 0.640 | 0.875 | 0.714 | N/A | N/A |
| **Ablation: No Relationship Validation** | 0.583 | 0.700 | 0.636 | 0.625 | N/A | N/A | N/A |
| **ERI-X Full (Evidence-Aware)** | **0.625** | 0.500 | 0.556 | **0.375** | **0.792** | **0.826** | **0.809** |

- **Average End-to-End Scenario Latency:** `72.84 ms` across all 18 scenarios.
- **Missing-Telemetry Robustness (`collector_outage`):** `0.944` (`17/18` scenarios flagged open evidence gaps; the single non-flagged case `S08` is a benign local file-only scan where `windows_event_log` is `SOURCE_NOT_APPLICABLE`).

## 3. Key Findings & Limitations

1. **False-Positive Reduction:** ERI-X Full reduced incident FPR from `0.875` (naive correlation) and `0.625` (individual agents) down to `0.375` by rejecting domain-only mentions, user-only links, and temporal-only associations.
2. **Conservative Uncertainty Tradeoff:** ERI-X Full's lower incident recall (`0.500`) reflects its conservative refusal to force a `leading` attack hypothesis on single-agent or incomplete-telemetry scenarios (`S07`, `S17`) when cross-domain corroboration is absent.
3. **Scope Boundary:** Results are measured on 18 deterministic synthetic/recorded scenarios in a local SQLite environment, not on a live enterprise SOC traffic corpus.
