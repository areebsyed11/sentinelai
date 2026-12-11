"""Investigation execution, real-time SSE streaming, history, and structured report export endpoints."""

from __future__ import annotations

import asyncio
import json
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session
from sse_starlette.sse import EventSourceResponse

from app.database import get_db
from app.llm_provider import get_llm_status
from app.models import Alert, Investigation
from app.services.visibility import dashboard_investigations, exclude_benchmark_runs
from app.schemas import (
    InvestigationDetailOut,
    InvestigationSummaryOut,
    StartInvestigationRequest,
)
from app.services.investigation_service import (
    event_broker,
    render_markdown_report,
    start_investigation_async,
)

router = APIRouter(prefix="/api/investigations", tags=["investigations"])


def _to_summary(inv: Investigation, db: Session) -> InvestigationSummaryOut:
    alert = db.get(Alert, inv.alert_id)
    out = InvestigationSummaryOut.model_validate(inv)
    if alert:
        out.alert_title = alert.title
        out.alert_category = alert.category
    return out


def _to_detail(inv: Investigation, db: Session) -> InvestigationDetailOut:
    alert = db.get(Alert, inv.alert_id)
    out = InvestigationDetailOut.model_validate(inv)
    if alert:
        out.alert_title = alert.title
        out.alert_category = alert.category
    return out


@router.post("/start", response_model=InvestigationDetailOut, status_code=202)
def start_investigation(req: StartInvestigationRequest, db: Session = Depends(get_db)):
    llm_info = get_llm_status()
    if not llm_info["key_configured"]:
        raise HTTPException(
            status_code=400,
            detail=(
                f"LLM provider '{llm_info['provider']}' is not configured with an API key yet. "
                "Open Settings in the dashboard or edit backend/.env to add your API key (or switch to local Ollama)."
            ),
        )
    try:
        inv = start_investigation_async(
            db=db,
            alert_id=req.alert_id,
            architecture_mode=req.architecture_mode,
        )
        return _to_detail(inv, db)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("", response_model=List[InvestigationSummaryOut])
def list_investigations(
    alert_id: Optional[str] = Query(default=None),
    architecture_mode: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    query = exclude_benchmark_runs(db.query(Investigation))
    if alert_id:
        query = query.filter(Investigation.alert_id == alert_id)
    if architecture_mode and architecture_mode != "all":
        query = query.filter(Investigation.architecture_mode == architecture_mode)
    items = dashboard_investigations(query.order_by(Investigation.started_at.desc()).all(), db)[:limit]
    return [_to_summary(i, db) for i in items]


@router.get("/{investigation_id}", response_model=InvestigationDetailOut)
def get_investigation(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail=f"Investigation '{investigation_id}' not found.")
    return _to_detail(inv, db)


@router.get("/{investigation_id}/stream")
async def stream_investigation_events(investigation_id: str, db: Session = Depends(get_db)):
    """Real-time Server-Sent Events stream delivering live agent steps, tool outputs, and completion."""
    inv = db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail=f"Investigation '{investigation_id}' not found.")

    loop = asyncio.get_running_loop()
    queue, history = event_broker.subscribe(investigation_id, loop)

    async def event_generator():
        try:
            # Replay any steps already emitted before client connected
            for past_ev in history:
                yield {"event": past_ev.get("event", "message"), "data": json.dumps(past_ev)}
                if past_ev.get("event") in ("investigation_completed", "investigation_failed"):
                    return

            # If DB already finalized without live broker history (e.g., server restart), send terminal event
            if inv.status in ("completed", "awaiting_approval", "failed") and not history:
                yield {
                    "event": "investigation_completed" if inv.status != "failed" else "investigation_failed",
                    "data": json.dumps(
                        {
                            "event": "investigation_completed" if inv.status != "failed" else "investigation_failed",
                            "investigation_id": investigation_id,
                            "status": inv.status,
                            "verdict": inv.verdict,
                            "severity": inv.severity,
                            "error": inv.error_message,
                        }
                    ),
                }
                return

            while True:
                try:
                    ev = await asyncio.wait_for(queue.get(), timeout=20.0)
                    yield {"event": ev.get("event", "message"), "data": json.dumps(ev)}
                    if ev.get("event") in ("investigation_completed", "investigation_failed"):
                        break
                except asyncio.TimeoutError:
                    yield {"event": "heartbeat", "data": json.dumps({"status": "running"})}
        finally:
            event_broker.unsubscribe(investigation_id, queue)

    return EventSourceResponse(event_generator())


@router.get("/{investigation_id}/export/markdown", response_class=PlainTextResponse)
def export_investigation_markdown(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail=f"Investigation '{investigation_id}' not found.")
    alert = db.get(Alert, inv.alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Associated alert not found.")
    return render_markdown_report(inv, alert)
