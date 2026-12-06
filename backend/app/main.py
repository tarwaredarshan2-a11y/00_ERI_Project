"""Main FastAPI application entry point for ERI."""
from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import agents, auth, evidence, incidents, integrations, investigations, overview, responses
from app.collectors.local_collectors import run_all_collectors
from app.core.config import settings
from app.database.migrations import run_migrations
from app.database.seed import seed_database
from app.database.session import SessionLocal, engine


async def _background_collector_loop() -> None:
    """Periodically run Level 2 autonomous collectors without manual uploads."""
    while True:
        try:
            db = SessionLocal()
            try:
                run_all_collectors(db, "ORG-001")
            finally:
                db.close()
        except Exception:
            pass
        await asyncio.sleep(max(10, settings.auto_collector_interval_seconds))


@asynccontextmanager
async def lifespan(_: FastAPI):
    run_migrations(engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()

    task = None
    if settings.auto_collector_enabled and not os.getenv("PYTEST_CURRENT_TEST"):
        task = asyncio.create_task(_background_collector_loop())
    try:
        yield
    finally:
        if task:
            task.cancel()


app = FastAPI(
    title="ERI — Evidence-based Risk Intelligence API",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(overview.router)
app.include_router(incidents.router)
app.include_router(agents.router)
app.include_router(evidence.router)
app.include_router(integrations.router)
app.include_router(investigations.router)
app.include_router(responses.router)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "eri-backend"}
