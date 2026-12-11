"""Comparative Evaluation endpoints comparing Single-Prompt, Single-Agent, Multi-Agent (No Critic), and Full Multi-Agent."""

from __future__ import annotations

from typing import List

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.llm_provider import get_llm_status
from app.models import Alert, EvaluationRun
from app.schemas import EvaluationRunOut, EvaluationStartRequest
from app.services.evaluation_report import render_evaluation_report_markdown
from app.services.evaluation_service import start_evaluation_run_async

router = APIRouter(prefix="/api/evaluation", tags=["evaluation"])


@router.get("/scenarios")
def list_evaluation_scenarios(db: Session = Depends(get_db)):
    """Return metadata for the labeled benchmark scenarios shown in the dashboard (DEMO_SCENARIOS)."""
    alerts = (
        db.query(Alert)
        .filter(Alert.is_benchmark_scenario == True)  # noqa: E712
        .order_by(Alert.id.asc())
        .all()
    )
    alerts = [a for a in alerts if settings.is_scenario_visible(a.scenario_id, True)]
    return [
        {
            "alert_id": a.id,
            "scenario_id": a.scenario_id,
            "title": a.title,
            "category": a.category,
            "expected_verdict": a.expected_verdict,
            "expected_severity": a.expected_severity,
            "expected_mitre_ids": a.expected_mitre_ids or [],
            "expected_evidence_ids": a.expected_evidence_ids or [],
        }
        for a in alerts
    ]


@router.post("/runs", response_model=EvaluationRunOut, status_code=202)
def start_evaluation_run(req: EvaluationStartRequest, db: Session = Depends(get_db)):
    llm_info = get_llm_status()
    if not llm_info["key_configured"]:
        raise HTTPException(
            status_code=400,
            detail=(
                f"LLM provider '{llm_info['provider']}' is not configured with an API key yet. "
                "Configure your API key in Settings or backend/.env before running live evaluations."
            ),
        )
    try:
        run = start_evaluation_run_async(
            db=db,
            name=req.name,
            configurations=req.configurations,
            scenario_ids=req.scenario_ids,
        )
        return EvaluationRunOut.model_validate(run)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/runs", response_model=List[EvaluationRunOut])
def list_evaluation_runs(db: Session = Depends(get_db)):
    runs = db.query(EvaluationRun).order_by(EvaluationRun.started_at.desc()).limit(25).all()
    return [EvaluationRunOut.model_validate(r) for r in runs]


@router.get("/runs/{run_id}", response_model=EvaluationRunOut)
def get_evaluation_run(run_id: str, db: Session = Depends(get_db)):
    run = db.get(EvaluationRun, run_id)
    if not run:
        raise HTTPException(status_code=404, detail=f"Evaluation run '{run_id}' not found.")
    return EvaluationRunOut.model_validate(run)


@router.get("/runs/{run_id}/report/markdown", response_class=PlainTextResponse)
def export_evaluation_report(run_id: str, db: Session = Depends(get_db)):
    """Download the comparative Evaluation Report for a run as Markdown."""
    run = db.get(EvaluationRun, run_id)
    if not run:
        raise HTTPException(status_code=404, detail=f"Evaluation run '{run_id}' not found.")
    md = render_evaluation_report_markdown(run)
    return PlainTextResponse(
        md,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="SentinelAI_Evaluation_{run_id}.md"'},
    )
