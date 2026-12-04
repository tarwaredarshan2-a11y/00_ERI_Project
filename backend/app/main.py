"""Main FastAPI application entry point for ERI."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import agents, auth, evidence, incidents, integrations, overview
from app.core.config import settings
from app.database.seed import seed_database
from app.database.session import Base, SessionLocal, engine


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    yield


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


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "eri-backend"}
