"""SentinelAI FastAPI Application Entry Point."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import (
    routes_alerts,
    routes_approvals,
    routes_evaluation,
    routes_investigations,
    routes_system,
)
from app.config import settings
from app.data.seed_data import seed_alerts_in_db
from app.database import SessionLocal, init_db
from app.rag.knowledge_base import get_knowledge_base


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # 1. Initialize SQLite tables
    init_db()
    # 2. Seed synthetic datasets & 15 labeled benchmark scenarios
    db = SessionLocal()
    try:
        seed_alerts_in_db(db, force_reset=False)
    finally:
        db.close()
    # 3. Initialize persistent ChromaDB RAG Knowledge Base (MITRE ATT&CK + CVEs)
    get_knowledge_base(allow_model_download=False)
    yield


app = FastAPI(
    title="SentinelAI — Autonomous Multi-Agent SOC Investigation API",
    description=(
        "Read-only autonomous multi-agent system for security alert triage, log correlation, "
        "MITRE ATT&CK/CVE RAG retrieval, critic verification, human-in-the-loop oversight, "
        "and comparative architecture evaluation."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list + ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(routes_system.router)
app.include_router(routes_alerts.router)
app.include_router(routes_investigations.router)
app.include_router(routes_approvals.router)
app.include_router(routes_evaluation.router)


@app.get("/")
def root():
    return {
        "name": "SentinelAI API",
        "version": "1.0.0",
        "read_only": True,
        "docs": "/docs",
    }
