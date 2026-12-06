# ERI Release Candidate Checklist

- [x] **Feature Preservation:** All 4 specialist agents, Coordinator, Auth/RBAC, Collectors, APIs, DB models, and 17 UI routes preserved.
- [x] **Live-First Default Mode:** `ERI_OPERATING_MODE=live`, `ERI_SEED_DEMO_DATA=false` (`0` fake incidents on startup).
- [x] **Restart Idempotency Fix:** `email_agent/analyzer.py` now sets `hash_ref = sha256(raw_eml)` so `.eml` files in `ERI-Monitored/` are not re-investigated across server restarts.
- [x] **Non-Blocking Background Collector:** `main.py` runs `run_all_collectors` via `asyncio.to_thread`.
- [x] **Dynamic Multi-Agent Coordination:** `InvestigationSupervisor` coordinates Email, File, Network, and Log agents with `TaskValidator` guardrails, `TaskDispatcher` timeouts/retries, and `CompletionEngine`.
- [x] **UI Polish:** Command Center palette (`#0B1120` / `#0F172A` / `#151F32` / `#38BDF8`) + combined `/agent-network` (4-stage pipeline, Situation Graph, Radar, Swimlane Timeline).
- [x] **Backend Tests:** `31/31` passing across 6 pytest suites.
- [x] **Frontend Build:** `tsc -b && vite build` passing (`0` errors).
- [x] **Release Status:** **READY FOR CONTROLLED DEMONSTRATION** (and local/academic pilot with documented external/OS prerequisites).
