"""SentinelAI API: autonomous multi-agent SOC triage (FastAPI entry point)."""

from __future__ import annotations

import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select

from app.api import alerts, evaluation, investigations, study, system, telemetry
from app.config import BACKEND_DIR, settings
from app.db import SessionLocal, init_db
from app.models import Alert, Investigation

FRONTEND_DIST = BACKEND_DIR.parent / "frontend" / "dist"


def _startup() -> None:
    init_db()
    db = SessionLocal()
    try:
        if not db.scalar(select(Alert.id).limit(1)):
            from app.services.detection import run_detection

            run_detection(db)
        # Investigations interrupted by a restart cannot continue (their in-memory run state is gone).
        for inv in db.scalars(select(Investigation).where(Investigation.status.in_(("queued", "running", "resuming")))):
            inv.status, inv.error = "failed", "Interrupted by a server restart."
        db.commit()
    finally:
        db.close()
    from app.services.evaluation.runner import resume_interrupted

    resume_interrupted()

    def warm() -> None:
        from app.rag.knowledge_base import get_case_memory, get_kb

        try:
            get_kb().search("warm up", top_k=1)
            if settings.case_memory:
                s = SessionLocal()
                try:
                    keep = set(s.scalars(select(Investigation.id)))
                finally:
                    s.close()
                get_case_memory().prune(keep)
        except Exception:  # noqa: BLE001
            pass

    threading.Thread(target=warm, daemon=True).start()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _startup()
    yield


app = FastAPI(
    title="SentinelAI",
    description="Autonomous multi-agent SOC triage: Sigma detection, LangGraph supervisor/specialist/critic agents, "
                "evidence-verified reports, human-in-the-loop approval, multi-model evaluation. Read-only by design.",
    version=system.VERSION,
    lifespan=lifespan,
)

app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origin_list, allow_credentials=False,
                   allow_methods=["*"], allow_headers=["*"])

for r in (system, alerts, telemetry, investigations, evaluation, study):
    app.include_router(r.router)


@app.get("/api/health")
def health() -> dict:
    return {"ok": True, "version": system.VERSION}


# Serve the built dashboard (frontend/dist) from the same origin when it exists.
if FRONTEND_DIST.exists():
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        target = FRONTEND_DIST / path
        if path and target.is_file() and FRONTEND_DIST in target.resolve().parents:
            return FileResponse(target)
        return FileResponse(FRONTEND_DIST / "index.html")
