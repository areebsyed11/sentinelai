"""Experiment runner: a resumable, quota-aware batch evaluation over labelled scenarios.

An experiment is the cross product scenarios x models x pipelines x guardrail modes x repeats. Cases run in
one worker thread per provider (so Groq, Gemini and a local Ollama model progress in parallel, each at its
own rate limit). When a provider reports an exhausted *daily* quota the remaining cases for that model stay
pending and the experiment pauses; resuming later continues where it stopped.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from sqlalchemy import select

from app.agents.graph import PIPELINES
from app.config import AGENT_ROLES, settings
from app.data.store import load_ground_truth
from app.db import SessionLocal, session_scope
from app.llm.runtime import DailyQuotaError, LLMConfigurationError, parse_spec
from app.models import Alert, Experiment, ExperimentCase, Investigation

# Rough LLM calls per case, used for the cost estimate shown before a run.
CALLS_PER_CASE = {"single_prompt": 1, "single_agent": 6, "multi_agent_no_critic": 11, "multi_agent": 13}
GUARD_CALLS_PER_CASE = 1  # Llama Prompt Guard on prose-like fields (cached; often 0)

_cancel: Dict[str, threading.Event] = {}
_threads: Dict[str, threading.Thread] = {}
_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Specs
# ---------------------------------------------------------------------------

def load_spec(path: str | Path) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    return list(v) if isinstance(v, (list, tuple)) else [v]


def normalise_spec(spec: Dict[str, Any]) -> Dict[str, Any]:
    gt = load_ground_truth()
    models = [m.strip() for m in _as_list(spec.get("models")) if str(m).strip()] or [settings.resolved_default_model]
    for m in models:
        parse_spec(m)  # raises on malformed specs
    pipelines = _as_list(spec.get("pipelines")) or ["multi_agent"]
    bad = [p for p in pipelines if p not in PIPELINES]
    if bad:
        raise ValueError(f"Unknown pipeline(s): {bad}. Choose from {list(PIPELINES)}")
    # YAML reads a bare `off` as False.
    guardrails = [("off" if g is False else "full" if g is True else str(g).lower())
                  for g in _as_list(spec.get("guardrails"))] or [settings.guardrails]
    if any(g not in ("off", "heuristic", "full") for g in guardrails):
        raise ValueError("guardrails must be off, heuristic or full")
    split = spec.get("split", "test")
    scenarios = _as_list(spec.get("scenarios"))
    if not scenarios:
        cats = set(_as_list(spec.get("categories")))
        scenarios = [s["scenario_id"] for s in gt["scenarios"]
                     if (split == "all" or s["split"] == split)
                     and (not cats or s["category"] in cats)
                     and (not spec.get("adversarial_only") or s["adversarial"])]
    unknown = [s for s in scenarios if s not in gt["by_id"]]
    if unknown:
        raise ValueError(f"Unknown scenario(s): {unknown}")
    if spec.get("limit"):
        scenarios = scenarios[: int(spec["limit"])]
    return {
        "name": spec.get("name") or f"{len(models)} model(s) x {len(pipelines)} pipeline(s)",
        "description": spec.get("description", ""),
        "models": models,
        "pipelines": pipelines,
        "guardrails": guardrails,
        "split": split,
        "scenarios": scenarios,
        "repeats": max(1, int(spec.get("repeats", 1))),
    }


def plan_cases(spec: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Order matters: every arm of one scenario runs before the next scenario, so partial results stay paired."""
    out = []
    for r in range(spec["repeats"]):
        for sid in spec["scenarios"]:
            for model in spec["models"]:
                for g in spec["guardrails"]:
                    for p in spec["pipelines"]:
                        out.append({"scenario_id": sid, "model": model, "pipeline": p, "guardrails": g, "repeat": r})
    return out


def estimate(spec: Dict[str, Any]) -> Dict[str, Any]:
    spec = normalise_spec(spec)
    cases = plan_cases(spec)
    per_model: Dict[str, int] = defaultdict(int)
    for c in cases:
        per_model[c["model"]] += CALLS_PER_CASE[c["pipeline"]]
    guard = sum(GUARD_CALLS_PER_CASE for c in cases if c["guardrails"] == "full")
    return {"spec": spec, "cases": len(cases), "llm_calls_per_model": dict(per_model),
            "llm_calls_total": sum(per_model.values()), "guard_calls_max": guard}


# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------

def create_experiment(db, spec: Dict[str, Any]) -> Experiment:
    from app.services.detection import run_detection

    spec = normalise_spec(spec)
    if not db.scalar(select(Alert.id).limit(1)):
        run_detection(db)
    alert_of = {a.scenario_id: a.id for a in db.scalars(select(Alert)).all() if a.scenario_id}
    missing = [s for s in spec["scenarios"] if s not in alert_of]
    if missing:
        raise ValueError(f"No alert was raised for scenario(s) {missing}; re-run detection.")
    exp = Experiment(id="EXP-" + uuid.uuid4().hex[:6].upper(), name=spec["name"], spec=spec, status="queued",
                     notes=spec.get("description") or None)
    db.add(exp)
    cases = plan_cases(spec)
    for c in cases:
        db.add(ExperimentCase(experiment_id=exp.id, alert_id=alert_of[c["scenario_id"]], **c))
    exp.total_cases = len(cases)
    db.commit()
    return exp


def is_running(exp_id: str) -> bool:
    t = _threads.get(exp_id)
    return bool(t and t.is_alive())


def start_experiment(exp_id: str) -> bool:
    with _lock:
        if is_running(exp_id):
            return False
        _cancel[exp_id] = threading.Event()
        t = threading.Thread(target=run_experiment, args=(exp_id,), name=f"exp-{exp_id}", daemon=True)
        _threads[exp_id] = t
        t.start()
        return True


def cancel_experiment(exp_id: str) -> None:
    ev = _cancel.get(exp_id)
    if ev:
        ev.set()
    with session_scope() as db:
        exp = db.get(Experiment, exp_id)
        if exp and not is_running(exp_id) and exp.status in ("queued", "running"):
            exp.status = "cancelled"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def run_experiment(exp_id: str) -> None:
    with session_scope() as db:
        exp = db.get(Experiment, exp_id)
        if exp is None:
            return
        exp.status = "running"
        exp.started_at = exp.started_at or _now()
        # Cases left "running" by a crash or restart are retried.
        for c in db.scalars(select(ExperimentCase).where(ExperimentCase.experiment_id == exp_id,
                                                         ExperimentCase.status == "running")):
            c.status = "pending"
        pending = db.scalars(select(ExperimentCase).where(ExperimentCase.experiment_id == exp_id,
                                                          ExperimentCase.status == "pending")
                             .order_by(ExperimentCase.id)).all()
        by_provider: Dict[str, List[int]] = defaultdict(list)
        for c in pending:
            by_provider[parse_spec(c.model)[0]].append(c.id)

    cancel = _cancel.setdefault(exp_id, threading.Event())
    exhausted: Dict[str, str] = {}

    def worker(case_ids: List[int]) -> None:
        for cid in case_ids:
            if cancel.is_set():
                return
            run_case(cid, exhausted)

    threads = [threading.Thread(target=worker, args=(ids,), daemon=True) for ids in by_provider.values()]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    from app.services.evaluation.summary import summarise

    with session_scope() as db:
        exp = db.get(Experiment, exp_id)
        left = db.scalar(select(ExperimentCase.id).where(ExperimentCase.experiment_id == exp_id,
                                                         ExperimentCase.status == "pending").limit(1))
        if cancel.is_set():
            exp.status = "cancelled"
        elif left and exhausted:
            exp.status = "paused"
            exp.notes = ("Daily quota exhausted for " + ", ".join(sorted(exhausted)) +
                         ". Resume when the quota resets.")
        else:
            exp.status = "completed"
            exp.finished_at = _now()
        exp.summary = summarise(db, exp_id)


def run_case(case_id: int, exhausted: Dict[str, str]) -> None:
    from app.services.evaluation.metrics import score_case
    from app.services.investigations import create_investigation, execute

    gt = load_ground_truth()["by_id"]
    while True:
        with session_scope() as db:
            case = db.get(ExperimentCase, case_id)
            if case.status != "pending" or case.model in exhausted:
                return
            case.status = "running"
            case.attempts += 1
            alert = db.get(Alert, case.alert_id)
            inv = create_investigation(db, alert, case.pipeline, models={r: case.model for r in AGENT_ROLES},
                                       interactive=False, experiment_id=case.experiment_id, guardrails=case.guardrails)
            case.investigation_id = inv.id
            attempts, inv_id, model, sid = case.attempts, inv.id, case.model, case.scenario_id
        try:
            execute(inv_id, use_case_memory=False)
        except DailyQuotaError as exc:
            exhausted[model] = str(exc)[:200]
            with session_scope() as db:
                case = db.get(ExperimentCase, case_id)
                case.status, case.attempts = "pending", max(0, case.attempts - 1)
                case.error = f"Deferred: daily quota exhausted ({str(exc)[:200]})"
            return
        except LLMConfigurationError as exc:
            exhausted[model] = str(exc)[:200]
            with session_scope() as db:
                case = db.get(ExperimentCase, case_id)
                case.status, case.error = "pending", f"Model not configured: {str(exc)[:300]}"
            return
        except Exception as exc:  # noqa: BLE001
            with session_scope() as db:
                case = db.get(ExperimentCase, case_id)
                case.error = f"{type(exc).__name__}: {str(exc)[:500]}"
                if attempts >= settings.eval_max_attempts:
                    case.status = "failed"
                    case.finished_at = _now()
                    exp = db.get(Experiment, case.experiment_id)
                    exp.failed_cases += 1
                    return
                case.status = "pending"
            time.sleep(5)
            continue
        with session_scope() as db:
            case = db.get(ExperimentCase, case_id)
            inv = db.get(Investigation, inv_id)
            ledger_ids = [i["id"] for i in (inv.ledger or [])]
            case.metrics = score_case(inv.report or {}, gt[sid], ledger_ids, inv.usage, inv.duration_ms, inv.tool_calls)
            case.status = "done"
            case.error = None
            case.finished_at = _now()
            exp = db.get(Experiment, case.experiment_id)
            exp.done_cases += 1
        return


def reset_failed(db, exp_id: str) -> int:
    rows = db.scalars(select(ExperimentCase).where(ExperimentCase.experiment_id == exp_id,
                                                   ExperimentCase.status == "failed")).all()
    for c in rows:
        c.status, c.attempts = "pending", 0
    exp = db.get(Experiment, exp_id)
    exp.failed_cases = max(0, exp.failed_cases - len(rows))
    db.commit()
    return len(rows)


def resume_interrupted() -> None:
    """On API start-up, experiments left 'running' by a previous process are marked paused (not auto-resumed)."""
    db = SessionLocal()
    try:
        for exp in db.scalars(select(Experiment).where(Experiment.status == "running")):
            exp.status = "paused"
            exp.notes = "Interrupted by a server restart. Resume to continue."
        db.commit()
    finally:
        db.close()
