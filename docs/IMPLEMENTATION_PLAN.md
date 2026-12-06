# ERI Mini-SOC Implementation Plan (Phased — Completed)

## Dependency-Aware Phase Sequence

1. **Phase 1 — Repository Audit, Architecture Documentation & Baseline Tests** *(Completed)*
   - Produced `ARCHITECTURE_AUDIT.md`, `CURRENT_VS_TARGET_ARCHITECTURE.md`, `IMPLEMENTATION_PLAN.md`, `KNOWN_LIMITATIONS.md`.

2. **Phase 2 — Common Schemas, Agent Contracts, Registry & Shared Investigation State** *(Completed)*
   - Added `backend/app/schemas/soc.py`, `BaseAgent` + `AgentRegistry` + `AgentCapabilityRegistry` (`backend/app/agents/base.py`, `registry.py`), `backend/app/database/migrations.py`, new ORM tables in `db_models.py`, and `InvestigationStateManager` (`state_manager.py`).

3. **Phase 3 — Dynamic Orchestration, Task Proposals, Validation & Dispatch** *(Completed)*
   - Implemented `InvestigationSupervisor`, `TaskPlanner`, `TaskValidator`, `TaskDispatcher`, `TaskQueue`, and `CompletionEngine`.
   - Added late-event reassessment (`POST /api/investigations/{id}/events`), USB-to-File delegation, scoped agent context, and invalid/unavailable agent handling.

4. **Phase 4 — Evidence Graph, Provenance & Correlation Improvements** *(Completed)*
   - Persisted `EvidenceLinkRecord` edges (`observed` vs `inferred`), duplicate-evidence detection, and conflicting-evidence detection in `correlation.py`.

5. **Phase 5 — Ingestion Adapters, Real Telemetry & Source Health Checks** *(Completed)*
   - Added `backend/app/ingestion/adapters.py` (`normalize_ingestion_event`, `get_data_source_health`) and wired Zeek/Network/Log routes through `orchestrate_event_investigation`.

6. **Phase 6 — Risk Engine Improvements, Incident Lifecycle, Human Approval & Reports** *(Completed)*
   - Upgraded `risk.py` (duplicate suppression, asset criticality, exploit bonus), added `response_engine.py` (RBAC approval, dry-run, verification/reopen), `require_roles` in `security.py`, and 13-section `report_builder.py`.

7. **Phase 7 — Dashboard Integration, End-to-End Tests & Documentation** *(Completed)*
   - Added `InvestigationWorkspace.tsx`, upgraded `Integrations.tsx` (`DEMO DATA` labeling + `/api/sources/health`), and added `test_soc_orchestration.py` + `test_coordinated_intelligence.py` (`23/23` backend tests passing, `npm run build` passing).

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
