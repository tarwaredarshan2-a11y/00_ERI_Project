# ERI Mini-SOC Implementation Plan (Phased)

## Dependency-Aware Phase Sequence

1. **Phase 1 — Repository Audit, Architecture Documentation & Baseline Tests** *(Current Phase)*
   - Produce `ARCHITECTURE_AUDIT.md`, `CURRENT_VS_TARGET_ARCHITECTURE.md`, `IMPLEMENTATION_PLAN.md`, `KNOWN_LIMITATIONS.md`.
   - Establish baseline test results and document the `test_eri.py` hang.

2. **Phase 2 — Common Schemas, Agent Contracts, Registry & Shared Investigation State**
   - *Depends on:* Phase 1.
   - *Deliverables:*
     - Add normalized Pydantic v2 schemas (`SecurityEvent`, `SecurityIndicator`, `AgentFinding`, `Evidence`, `Investigation`, `AgentTask`, `AgentTaskProposal`, `AgentMessage`, `ResponseAction`, `AuditEvent`) while keeping `FindingSchema` backward-compatible.
     - Define `BaseAgent` interface, `AgentRegistry`, and `AgentCapabilityRegistry` wrapping the 4 existing analyzers without replacing their deterministic detection engines.
     - Add SQLite-safe additive DB migration runner (e.g., `backend/app/database/migrations.py`) and new ORM tables (`investigations`, `security_events`, `agent_tasks`, `agent_task_proposals`, `agent_messages`, `response_actions`, `audit_events`, `evidence_links`).
     - Implement `InvestigationStateManager`.

3. **Phase 3 — Dynamic Orchestration, Task Proposals, Validation & Dispatch**
   - *Depends on:* Phase 2.
   - *Deliverables:*
     - Implement `InvestigationSupervisor`, `TaskPlanner`, `TaskValidator`, `TaskDispatcher`, `TaskQueue`, and `CompletionEngine`.
     - Enforce safeguards: max duration, max tasks, max delegation depth, max retries, per-agent timeout, duplicate-task & cycle detection, per-agent tool permissions, rate/budget limits, and visible `failed` task recording.
     - Update specialist agents to emit structured `AgentTaskProposal`s (e.g., Email -> File/Network; File -> Network; Network -> Endpoint Log) without removing existing direct-call signatures.
     - Refactor `orchestrate_email_investigation` to delegate to the new supervisor while preserving the `POST /api/agents/orchestrate` response contract.

4. **Phase 4 — Evidence Graph, Provenance & Correlation Improvements**
   - *Depends on:* Phase 2 & Phase 3.
   - *Deliverables:*
     - Persist graph edges (`observed` vs `inferred`, relationship confidence, temporal proximity vs causal distinction).
     - Add duplicate-evidence detection, conflicting-evidence identification, and missing-telemetry tracking.
     - Expose authorized evidence-query interfaces for agents to read shared context without duplicating records.

5. **Phase 5 — Ingestion Adapters, Real Telemetry & Source Health Checks**
   - *Depends on:* Phase 2 & Phase 4.
   - *Deliverables:*
     - Modularize ingestion adapters for Email, File, Network, Endpoint Logs, Auth/Identity, and Threat Intel feeds.
     - Replace synthetic `outlook.exe` injection in orchestration with real context-driven Endpoint Log queries/proposals.
     - Clearly separate `SIMULATED` / `NOT_CONFIGURED` adapters (e.g., `SIMULATED_BAD_IPS`, ClamAV, IMAP) and expose honest source health checks.

6. **Phase 6 — Risk Engine Improvements, Incident Lifecycle, Human Approval & Reports**
   - *Depends on:* Phase 3 & Phase 4.
   - *Deliverables:*
     - Upgrade `risk.py` to incorporate asset criticality, threat-intel, exploit/execution evidence, and duplicate-evidence suppression while keeping severity, confidence, and impact distinct.
     - Implement `ResponseAction` approval policies, RBAC checks (`admin` / `senior_analyst`), dry-run support, execution/rollback guidance, and post-action verification (including incident reopening on failed verification).
     - Expand `GET /api/incidents/{id}/export` and JSON report endpoint to include all 13 required report sections.

7. **Phase 7 — Dashboard Integration, End-to-End Tests & Documentation**
   - *Depends on:* Phase 3–6.
   - *Deliverables:*
     - Upgrade existing React/TypeScript pages (`IncidentDetails`, `AgentManagement`, `Overview`, `Incidents`, `Integrations`) with Investigation Workspace, Agent Activity Monitor, and Response Approval views, labeling any demo/seeded items as `DEMO DATA`.
     - Fix `test_eri.py` ASGI/DB isolation issue and implement all 15 required test scenarios plus the full phishing-to-endpoint-to-C2-to-approval-to-verification E2E test, benign email test, and incomplete telemetry (`INSUFFICIENT_DATA`) test.

---

## 3. Exact Files & Modules Planned to Change / Be Created (Phases 2–7)

### New Backend Modules (Planned)
- `backend/app/schemas/soc.py` (normalized schemas: `SecurityEvent`, `Investigation`, `AgentTask`, `AgentTaskProposal`, `ResponseAction`, `AuditEvent`, etc.)
- `backend/app/database/migrations.py` (non-destructive SQLite/SQLAlchemy schema migration helper)
- `backend/app/agents/base.py` & `backend/app/agents/registry.py` (`BaseAgent`, `AgentRegistry`, `AgentCapabilityRegistry`)
- `backend/app/coordinator/state_manager.py`, `task_queue.py`, `task_validator.py`, `task_dispatcher.py`, `task_planner.py`, `supervisor.py`, `completion_engine.py`
- `backend/app/coordinator/response_engine.py` (policy-gated response recommendations, dry-run, verification)
- `backend/app/coordinator/report_builder.py` (13-section incident report generator)
- `backend/app/ingestion/adapters.py` (normalized ingestion adapters + source health)
- `backend/app/api/routes/investigations.py` & `backend/app/api/routes/responses.py`

### Existing Backend Modules to Modify Incrementally
- `backend/app/schemas/finding.py` & `backend/app/schemas/incident.py` (backward-compatible extensions)
- `backend/app/models/db_models.py` (new ORM tables)
- `backend/app/main.py` (run migrations on startup, register new routers)
- `backend/app/agents/{email_agent,file_agent,network_agent,log_agent}/analyzer.py` (wrap/extend with `BaseAgent` + proposal generation)
- `backend/app/coordinator/{orchestrator.py,correlation.py,risk.py}`
- `backend/app/collectors/local_collectors.py`
- `backend/app/api/routes/{agents.py,incidents.py,integrations.py,overview.py}`
- `backend/app/core/security.py` (RBAC role-enforcement dependency)
- `backend/tests/test_eri.py` + new test files for Phases 2–7

### Existing Frontend Modules to Modify Incrementally
- `frontend/src/types/eri.ts`
- `frontend/src/pages/{Overview.tsx,Incidents.tsx,IncidentDetails.tsx,AgentManagement.tsx,Integrations.tsx}`
- `frontend/src/App.tsx` & `frontend/src/components/layout/Sidebar.tsx` (if adding Investigation Workspace / Response Approval routes)

---

## 4. Potential Risks & Backward-Compatibility Concerns

1. **Existing SQLite Database (`backend/eri.db`):** Calling `Base.metadata.create_all()` only creates new tables; it does not add columns to existing tables (`incidents`, `evidence`). Additive `ALTER TABLE` migration logic in `migrations.py` is required so existing data is preserved without dropping tables.
2. **Existing API & Frontend Contracts:** `POST /api/agents/orchestrate`, `POST /api/agents/email/analyze`, `GET /api/incidents/{id}`, and `FindingSchema` are actively consumed by the React frontend and existing tests. All upgrades must preserve existing JSON keys or provide additive fields.
3. **Test Isolation (`test_core_logic.py` vs `test_eri.py`):** Importing `app.database.session` binds `engine` at module import time using `os.environ["DATABASE_URL"]`. Running multiple test modules in one pytest process shares the first-imported `engine`, and `_ASGIClient` + `asyncio.run` currently hangs in `test_eri.py`. Needs a clean `conftest.py` / `TestClient` or isolated engine fixture.
4. **LLM / Ollama Optionality:** Keeping deterministic engines as the primary authority ensures tests and offline deployments remain reliable and fast even when Ollama is absent.
