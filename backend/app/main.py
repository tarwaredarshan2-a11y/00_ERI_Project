"""Main FastAPI application entry point for ERI."""
from __future__ import annotations

import asyncio
import logging
import os
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import agents, auth, evidence, gmail, incidents, integrations, investigations, overview, responses
from app.collectors.local_collectors import run_all_collectors
from app.core.config import resolve_local_data_organisation_id, settings
from app.database.migrations import run_migrations
from app.database.seed import seed_database
from app.database.session import SessionLocal, engine
from app.integrations.gmail_oauth import poll_connected_gmail_accounts
from app.models.db_models import Organisation

logger = logging.getLogger(__name__)


def _run_collectors_once(poll_gmail: bool = True) -> None:
    db = SessionLocal()
    try:
        organisation_id = resolve_local_data_organisation_id()
        if settings.auto_collector_enabled and organisation_id:
            organisation = (
                db.query(Organisation)
                .filter(Organisation.id == organisation_id)
                .first()
            )
            if organisation:
                run_all_collectors(db, organisation.id)
            else:
                logger.error(
                    "Local collectors are configured for unknown organisation id %s",
                    organisation_id,
                )
        if (
            poll_gmail
            and settings.gmail_client_id
            and settings.gmail_client_secret
            and settings.gmail_token_encryption_key
        ):
            poll_connected_gmail_accounts(db)
    finally:
        db.close()


async def _background_collector_loop() -> None:
    """Periodically run live autonomous collectors in a worker thread without blocking asyncio."""
    next_gmail_poll = 0.0
    while True:
        try:
            now = time.monotonic()
            should_poll_gmail = now >= next_gmail_poll
            await asyncio.to_thread(_run_collectors_once, should_poll_gmail)
            if should_poll_gmail:
                next_gmail_poll = now + max(30, settings.gmail_poll_interval_seconds)
        except Exception:
            logger.exception("ERI background collector cycle failed")
        interval = (
            settings.auto_collector_interval_seconds
            if settings.auto_collector_enabled
            else settings.gmail_poll_interval_seconds
        )
        await asyncio.sleep(max(10, interval))


@asynccontextmanager
async def lifespan(_: FastAPI):
    run_migrations(engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()

    task = None
    collectors_enabled = settings.auto_collector_enabled or bool(
        settings.gmail_client_id
        and settings.gmail_client_secret
        and settings.gmail_token_encryption_key
    )
    if collectors_enabled and not os.getenv("PYTEST_CURRENT_TEST"):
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
app.include_router(gmail.router)
app.include_router(investigations.router)
app.include_router(responses.router)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "eri-backend", "operating_mode": settings.operating_mode}


@app.websocket("/ws/live")
async def websocket_live_feed(websocket: WebSocket) -> None:
    """Lightweight live status & collector summary stream for the dashboard."""
    await websocket.accept()
    try:
        from app.collectors.local_collectors import LAST_RUN_SUMMARY

        while True:
            await websocket.send_json(
                {
                    "type": "collector_heartbeat",
                    "operating_mode": settings.operating_mode,
                    "last_run_at": LAST_RUN_SUMMARY.get("last_run_at"),
                }
            )
            await asyncio.sleep(10)
    except WebSocketDisconnect:
        return
