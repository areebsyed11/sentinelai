"""Analyst user study endpoints (with vs without AI assistance)."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import StudySession, StudyTrial
from app.services.evaluation import study

router = APIRouter(prefix="/api/study", tags=["study"])


@router.get("/eligible")
def eligible(db: Session = Depends(get_db)) -> Dict[str, Any]:
    pool = study.eligible_alerts(db)
    return {"count": len(pool), "alerts": pool}


class SessionCreate(BaseModel):
    participant: str
    experience: Optional[str] = None
    n_trials: int = Field(default=8, ge=2, le=20)


@router.post("/sessions")
def create_session(body: SessionCreate, db: Session = Depends(get_db)) -> Dict[str, Any]:
    try:
        s = study.create_session(db, body.participant, body.experience, body.n_trials)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return study.session_view(db, s)


@router.get("/sessions/{session_id}")
def get_session(session_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    s = db.get(StudySession, session_id)
    if s is None:
        raise HTTPException(404, "Session not found")
    return study.session_view(db, s)


def _trial(db: Session, trial_id: int) -> StudyTrial:
    t = db.get(StudyTrial, trial_id)
    if t is None:
        raise HTTPException(404, "Trial not found")
    return t


@router.get("/trials/{trial_id}")
def get_trial(trial_id: int, db: Session = Depends(get_db)) -> Dict[str, Any]:
    return study.trial_view(db, _trial(db, trial_id))


@router.post("/trials/{trial_id}/start")
def start_trial(trial_id: int, db: Session = Depends(get_db)) -> Dict[str, Any]:
    t = _trial(db, trial_id)
    study.start_trial(db, t)
    return {"started_at": t.started_at.isoformat()}


class TrialSubmit(BaseModel):
    verdict: str = Field(pattern="^(confirmed_incident|suspicious|false_positive)$")
    severity: str = Field(pattern="^(low|medium|high|critical)$")
    confidence: int = Field(ge=1, le=5)


@router.post("/trials/{trial_id}/submit")
def submit_trial(trial_id: int, body: TrialSubmit, db: Session = Depends(get_db)) -> Dict[str, Any]:
    try:
        return study.submit_trial(db, _trial(db, trial_id), body.verdict, body.severity, body.confidence)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@router.get("/summary")
def summary(db: Session = Depends(get_db)) -> Dict[str, Any]:
    return study.study_summary(db)
