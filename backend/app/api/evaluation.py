"""Evaluation: labelled scenarios, experiments (create/run/resume/cancel), metrics, judge, reports, comparisons."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import BACKEND_DIR
from app.data.store import load_ground_truth
from app.db import get_db
from app.models import Alert, Experiment, ExperimentCase, Investigation, InvestigationEvent, JudgeScore
from app.services.evaluation import runner
from app.services.evaluation.judge import agreement, judge_experiment_async, scores_for
from app.services.evaluation.report import render_markdown
from app.services.evaluation.summary import case_rows, summarise, summarise_cases

router = APIRouter(prefix="/api/evaluation", tags=["evaluation"])
PRESETS_DIR = BACKEND_DIR / "experiments"


@router.get("/scenarios")
def scenarios(db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    alert_of = {a.scenario_id: a.id for a in db.scalars(select(Alert)).all() if a.scenario_id}
    out = []
    for s in load_ground_truth()["scenarios"]:
        out.append({k: s[k] for k in ("scenario_id", "title", "category", "split", "difficulty", "adversarial",
                                      "expected_verdict", "expected_severity", "expected_mitre", "notes", "start", "end")}
                   | {"alert_id": alert_of.get(s["scenario_id"]), "key_evidence_groups": len(s["key_evidence"])})
    return out


@router.get("/presets")
def presets() -> List[Dict[str, Any]]:
    out = []
    for p in sorted(PRESETS_DIR.glob("*.yaml")):
        try:
            spec = runner.load_spec(p)
            est = runner.estimate(spec)
            out.append({"id": p.stem, "file": p.name, "spec": est["spec"], "description": spec.get("description", ""),
                        "cases": est["cases"], "llm_calls_total": est["llm_calls_total"],
                        "llm_calls_per_model": est["llm_calls_per_model"]})
        except Exception as exc:  # noqa: BLE001
            out.append({"id": p.stem, "file": p.name, "error": str(exc)[:300]})
    return out


class SpecBody(BaseModel):
    spec: Optional[Dict[str, Any]] = None
    preset: Optional[str] = None
    start: bool = True


def _resolve_spec(body: SpecBody) -> Dict[str, Any]:
    if body.preset:
        path = PRESETS_DIR / f"{Path(body.preset).stem}.yaml"
        if not path.exists():
            raise HTTPException(404, "Preset not found")
        spec = runner.load_spec(path)
        spec.update(body.spec or {})
        return spec
    if not body.spec:
        raise HTTPException(400, "Provide spec or preset")
    return body.spec


@router.post("/estimate")
def estimate(body: SpecBody) -> Dict[str, Any]:
    try:
        return runner.estimate(_resolve_spec(body))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


def _exp_view(exp: Experiment, with_summary: bool = False) -> Dict[str, Any]:
    d = {"id": exp.id, "name": exp.name, "status": exp.status, "spec": exp.spec, "total_cases": exp.total_cases,
         "done_cases": exp.done_cases, "failed_cases": exp.failed_cases, "notes": exp.notes,
         "running": runner.is_running(exp.id), "created_at": exp.created_at.isoformat(),
         "started_at": exp.started_at.isoformat() if exp.started_at else None,
         "finished_at": exp.finished_at.isoformat() if exp.finished_at else None}
    if with_summary:
        d["summary"] = exp.summary
    return d


@router.post("/experiments")
def create_experiment(body: SpecBody, db: Session = Depends(get_db)) -> Dict[str, Any]:
    try:
        exp = runner.create_experiment(db, _resolve_spec(body))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if body.start:
        runner.start_experiment(exp.id)
    return _exp_view(exp)


@router.get("/experiments")
def list_experiments(db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    rows = db.scalars(select(Experiment).order_by(Experiment.created_at.desc())).all()
    out = []
    for e in rows:
        v = _exp_view(e)
        arms = (e.summary or {}).get("arms", [])
        v["headline"] = [{"label": a["label"], "accuracy": a["verdict_accuracy"]["mean"], "n": a["n"]} for a in arms]
        out.append(v)
    return out


def _get(db: Session, exp_id: str) -> Experiment:
    exp = db.get(Experiment, exp_id)
    if exp is None:
        raise HTTPException(404, "Experiment not found")
    return exp


@router.get("/experiments/{exp_id}")
def get_experiment(exp_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    exp = _get(db, exp_id)
    v = _exp_view(exp, with_summary=True)
    if runner.is_running(exp_id) or not exp.summary:
        v["summary"] = summarise(db, exp_id)  # live while running
    return v


@router.get("/experiments/{exp_id}/cases")
def get_cases(exp_id: str, db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    _get(db, exp_id)
    return case_rows(db, exp_id)


@router.post("/experiments/{exp_id}/start")
def start(exp_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    exp = _get(db, exp_id)
    if exp.status == "completed":
        raise HTTPException(409, "Experiment already completed")
    started = runner.start_experiment(exp_id)
    return {"started": started}


@router.post("/experiments/{exp_id}/cancel")
def cancel(exp_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    _get(db, exp_id)
    runner.cancel_experiment(exp_id)
    return {"ok": True}


@router.post("/experiments/{exp_id}/retry-failed")
def retry_failed(exp_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    exp = _get(db, exp_id)
    n = runner.reset_failed(db, exp_id)
    if n:
        exp.status = "paused"
        db.commit()
    return {"reset": n}


class JudgeBody(BaseModel):
    judge: Optional[str] = None
    limit: int = 0


@router.post("/experiments/{exp_id}/judge")
def judge(exp_id: str, body: JudgeBody, db: Session = Depends(get_db)) -> Dict[str, Any]:
    _get(db, exp_id)
    return {"started": judge_experiment_async(exp_id, body.judge, body.limit)}


@router.get("/experiments/{exp_id}/judgements")
def judgements(exp_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    cases = case_rows(db, exp_id)
    rows = scores_for(db, [c["investigation_id"] for c in cases if c["investigation_id"] and c["status"] == "done"])
    return {"scores": rows, "agreement": agreement(rows)}


@router.get("/experiments/{exp_id}/report.md", response_class=PlainTextResponse)
def report(exp_id: str, db: Session = Depends(get_db)) -> str:
    exp = _get(db, exp_id)
    cases = case_rows(db, exp_id)
    rows = scores_for(db, [c["investigation_id"] for c in cases if c["investigation_id"] and c["status"] == "done"])
    return render_markdown(exp, summarise_cases(cases), cases, rows)


@router.get("/compare")
def compare(ids: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    cases: List[Dict[str, Any]] = []
    for exp_id in [i.strip() for i in ids.split(",") if i.strip()]:
        _get(db, exp_id)
        cases += case_rows(db, exp_id)
    return summarise_cases(cases)


@router.delete("/experiments/{exp_id}")
def delete_experiment(exp_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    exp = _get(db, exp_id)
    if runner.is_running(exp_id):
        raise HTTPException(409, "Cancel the experiment first")
    inv_ids = [i for (i,) in db.execute(select(Investigation.id).where(Investigation.experiment_id == exp_id))]
    if inv_ids:
        db.execute(delete(InvestigationEvent).where(InvestigationEvent.investigation_id.in_(inv_ids)))
        db.execute(delete(JudgeScore).where(JudgeScore.investigation_id.in_(inv_ids)))
        db.execute(delete(Investigation).where(Investigation.id.in_(inv_ids)))
    db.execute(delete(ExperimentCase).where(ExperimentCase.experiment_id == exp_id))
    db.delete(exp)
    db.commit()
    return {"deleted": exp_id, "investigations": len(inv_ids)}
