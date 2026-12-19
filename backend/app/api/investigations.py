"""Investigations: launch, live trace (SSE), human-in-the-loop decisions, ratings, approvals queue, overview."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from sse_starlette.sse import EventSourceResponse

from app.agents.graph import PIPELINES
from app.config import AGENT_ROLES
from app.db import get_db
from app.models import Alert, Investigation, JudgeScore
from app.services.evaluation.judge import CRITERIA, judge_investigation, rate_human, scores_for
from app.services.investigations import (create_investigation, events_after, investigation_view, start_async,
                                         stream_events, submit_decision)

router = APIRouter(prefix="/api", tags=["investigations"])


class InvestigationCreate(BaseModel):
    alert_id: str
    pipeline: str = "multi_agent"
    model: Optional[str] = None  # one model for every agent
    models: Optional[Dict[str, str]] = None  # per-agent overrides
    interactive: bool = True
    guardrails: Optional[str] = None


@router.post("/investigations")
def create(body: InvestigationCreate, db: Session = Depends(get_db)) -> Dict[str, Any]:
    alert = db.get(Alert, body.alert_id)
    if alert is None:
        raise HTTPException(404, "Alert not found")
    if body.pipeline not in PIPELINES:
        raise HTTPException(400, f"Unknown pipeline. Choose from {PIPELINES}")
    models = dict(body.models or {})
    if body.model:
        models = {r: models.get(r) or body.model for r in AGENT_ROLES}
    if body.guardrails and body.guardrails not in ("off", "heuristic", "full"):
        raise HTTPException(400, "guardrails must be off, heuristic or full")
    inv = create_investigation(db, alert, body.pipeline, models=models or None, interactive=body.interactive,
                               guardrails=body.guardrails)
    start_async(inv.id)
    return investigation_view(inv)


@router.get("/investigations")
def list_investigations(alert_id: Optional[str] = None, status: Optional[str] = None,
                        include_experiments: bool = False, limit: int = 100,
                        db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    stmt = select(Investigation).order_by(Investigation.created_at.desc()).limit(min(limit, 500))
    if alert_id:
        stmt = stmt.where(Investigation.alert_id == alert_id)
    if status:
        stmt = stmt.where(Investigation.status == status)
    if not include_experiments:
        stmt = stmt.where(Investigation.experiment_id.is_(None))
    rows = db.scalars(stmt).all()
    titles = {a.id: a.title for a in db.scalars(select(Alert).where(Alert.id.in_({r.alert_id for r in rows})))}
    return [{**investigation_view(r, light=True), "alert_title": titles.get(r.alert_id)} for r in rows]


@router.get("/investigations/{inv_id}")
def get_investigation(inv_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    inv = db.get(Investigation, inv_id)
    if inv is None:
        raise HTTPException(404, "Investigation not found")
    alert = db.get(Alert, inv.alert_id)
    return {**investigation_view(inv), "alert_title": alert.title if alert else None,
            "ratings": scores_for(db, [inv_id]), "rating_criteria": CRITERIA}


@router.get("/investigations/{inv_id}/events")
def get_events(inv_id: str, after: int = 0, db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    return events_after(db, inv_id, after, limit=2000)


@router.get("/investigations/{inv_id}/stream")
async def stream(inv_id: str, after: int = 0) -> EventSourceResponse:
    return EventSourceResponse(stream_events(inv_id, after), ping=15)


class Decision(BaseModel):
    decision: str = Field(pattern="^(approve|reject)$")
    approved_actions: Optional[List[int]] = None
    verdict_override: Optional[str] = Field(default=None, pattern="^(confirmed_incident|suspicious|false_positive)$")
    notes: str = ""
    analyst: str = "analyst"


@router.post("/investigations/{inv_id}/decision")
def decide(inv_id: str, body: Decision, db: Session = Depends(get_db)) -> Dict[str, Any]:
    inv = db.get(Investigation, inv_id)
    if inv is None:
        raise HTTPException(404, "Investigation not found")
    if inv.status != "awaiting_approval":
        raise HTTPException(409, f"Investigation is {inv.status}, not awaiting approval")
    inv.status = "resuming"
    db.commit()
    submit_decision(inv_id, body.model_dump())
    return {"ok": True, "status": "resuming"}


class Rating(BaseModel):
    rater: str = "analyst"
    scores: Dict[str, int]
    rationale: str = ""


@router.post("/investigations/{inv_id}/rating")
def rate(inv_id: str, body: Rating, db: Session = Depends(get_db)) -> Dict[str, Any]:
    if db.get(Investigation, inv_id) is None:
        raise HTTPException(404, "Investigation not found")
    try:
        row = rate_human(db, inv_id, body.rater, body.scores, body.rationale)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"id": row.id, "overall": row.overall}


class JudgeRequest(BaseModel):
    judge: Optional[str] = None


@router.post("/investigations/{inv_id}/judge")
async def judge(inv_id: str, body: JudgeRequest) -> Dict[str, Any]:
    try:
        return await run_in_threadpool(judge_investigation, inv_id, body.judge)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(400, str(exc)) from exc


@router.get("/approvals")
def approvals(db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    rows = db.scalars(select(Investigation).where(Investigation.status == "awaiting_approval")
                      .order_by(Investigation.created_at)).all()
    out = []
    for inv in rows:
        alert = db.get(Alert, inv.alert_id)
        r = inv.report or {}
        out.append({"investigation_id": inv.id, "alert_id": inv.alert_id, "alert_title": alert.title if alert else "",
                    "created_at": inv.created_at.isoformat(), "verdict": r.get("verdict"), "severity": r.get("severity"),
                    "confidence": r.get("confidence"), "reasons": r.get("hitl", {}).get("reasons", []),
                    "actions": r.get("recommended_actions", []), "summary": r.get("executive_summary", ""),
                    "model": inv.primary_model, "pipeline": inv.pipeline})
    return out


@router.get("/overview")
def overview(db: Session = Depends(get_db)) -> Dict[str, Any]:
    alerts = db.scalars(select(Alert)).all()
    invs = db.scalars(select(Investigation).where(Investigation.experiment_id.is_(None))).all()
    done = [i for i in invs if i.status == "completed" and i.report]
    per_day: Dict[str, Counter] = defaultdict(Counter)
    for a in alerts:
        per_day[a.first_seen[:10]][a.severity] += 1
    by_model: Dict[str, Dict[str, Any]] = {}
    for i in invs:
        m = by_model.setdefault(i.primary_model, {"model": i.primary_model, "investigations": 0, "tokens": 0, "calls": 0})
        m["investigations"] += 1
        m["tokens"] += (i.input_tokens or 0) + (i.output_tokens or 0)
        m["calls"] += i.llm_calls or 0
    recent = sorted(invs, key=lambda i: i.created_at, reverse=True)[:8]
    titles = {a.id: a.title for a in alerts}
    durations = [i.duration_ms / 1000 for i in done if i.duration_ms]
    return {
        "alerts": {"total": len(alerts), "by_status": dict(Counter(a.status for a in alerts)),
                   "by_severity": dict(Counter(a.severity for a in alerts)),
                   "by_category": dict(Counter(a.category for a in alerts)),
                   "per_day": [{"day": d, **dict(c)} for d, c in sorted(per_day.items())]},
        "investigations": {"total": len(invs), "completed": len(done),
                           "running": sum(1 for i in invs if i.status in ("queued", "running", "resuming")),
                           "awaiting_approval": sum(1 for i in invs if i.status == "awaiting_approval"),
                           "failed": sum(1 for i in invs if i.status == "failed"),
                           "verdicts": dict(Counter(i.verdict for i in done)),
                           "mean_duration_s": round(sum(durations) / len(durations), 1) if durations else None,
                           "mean_confidence": round(sum(i.confidence or 0 for i in done) / len(done), 3) if done else None,
                           "tokens": sum((i.input_tokens or 0) + (i.output_tokens or 0) for i in invs),
                           "tool_calls": sum(i.tool_calls or 0 for i in invs)},
        "by_model": sorted(by_model.values(), key=lambda m: -m["investigations"]),
        "recent": [{**investigation_view(i, light=True), "alert_title": titles.get(i.alert_id)} for i in recent],
        "human_ratings": db.query(JudgeScore).filter(JudgeScore.judge.like("human:%")).count(),
    }
