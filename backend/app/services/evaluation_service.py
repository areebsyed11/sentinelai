"""Comparative Evaluation Harness comparing Single-Prompt, Single-Agent, Multi-Agent (No Critic), and Full Multi-Agent."""

from __future__ import annotations

import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.agents.scoring import SEVERITY_ORDER, compute_evidence_quality
from app.config import settings
from app.database import SessionLocal
from app.models import Alert, EvaluationCaseResult, EvaluationRun, Investigation
from app.services.investigation_service import execute_investigation_sync


def _aggregate_metrics(case_results: List[EvaluationCaseResult], configurations: List[str]) -> Dict[str, Any]:
    """Compute proposal evaluation metrics & error breakdown per architecture configuration."""
    by_config: Dict[str, Dict[str, Any]] = {}

    for cfg in configurations:
        rows = [r for r in case_results if r.configuration == cfg]
        n = len(rows)
        if n == 0:
            by_config[cfg] = {"cases_evaluated": 0}
            continue

        benign_rows = [r for r in rows if r.expected_verdict == "false_positive"]
        fp_count = sum(1 for r in benign_rows if r.is_false_positive)
        fpr = round((fp_count / len(benign_rows)) * 100.0, 1) if benign_rows else 0.0

        verdict_acc = round((sum(1 for r in rows if r.verdict_correct) / n) * 100.0, 1)
        sev_exact = round((sum(1 for r in rows if r.severity_exact_match) / n) * 100.0, 1)
        sev_within1 = round((sum(1 for r in rows if r.severity_within_one) / n) * 100.0, 1)
        avg_ev_quality = round(sum(r.evidence_quality_score for r in rows) / n, 1)
        avg_conf = round((sum(r.confidence_score for r in rows) / n) * 100.0, 1)
        avg_time = round(sum(r.duration_seconds for r in rows) / n, 2)
        avg_tools = round(sum(r.tool_calls_count for r in rows) / n, 1)

        total_hallucinations = sum(r.hallucinated_citations for r in rows)
        total_missed = sum(r.missed_indicators for r in rows)
        unnecessary_esc = sum(1 for r in rows if r.unnecessary_escalation)
        incorrect_cls = sum(1 for r in rows if not r.verdict_correct)

        # Per-category verdict accuracy
        categories = sorted({r.category for r in rows})
        category_acc = {}
        for cat in categories:
            c_rows = [r for r in rows if r.category == cat]
            category_acc[cat] = round(
                (sum(1 for r in c_rows if r.verdict_correct) / len(c_rows)) * 100.0, 1
            )

        by_config[cfg] = {
            "cases_evaluated": n,
            "verdict_accuracy_pct": verdict_acc,
            "false_positive_rate_pct": fpr,
            "false_positives_count": fp_count,
            "benign_cases_count": len(benign_rows),
            "severity_exact_agreement_pct": sev_exact,
            "severity_within_one_pct": sev_within1,
            "avg_evidence_quality": avg_ev_quality,
            "avg_confidence_pct": avg_conf,
            "avg_investigation_time_sec": avg_time,
            "avg_tool_calls": avg_tools,
            "errors": {
                "incorrect_classifications": incorrect_cls,
                "hallucinated_citations": total_hallucinations,
                "missed_indicators": total_missed,
                "unnecessary_escalations": unnecessary_esc,
            },
            "category_accuracy_pct": category_acc,
        }

    return {"by_configuration": by_config}


def _evaluate_single_case(
    db: Session,
    run_id: str,
    alert: Alert,
    cfg: str,
) -> EvaluationCaseResult:
    inv_id = f"EVAL-{uuid.uuid4().hex[:8].upper()}"
    inv = Investigation(
        id=inv_id,
        alert_id=alert.id,
        architecture_mode=cfg,
        llm_provider=settings.llm_provider,
        llm_model=settings.llm_model,
        status="running",
        approval_status="not_required",
    )
    db.add(inv)
    db.commit()

    completed_inv = execute_investigation_sync(
        investigation_id=inv_id,
        alert_id=alert.id,
        architecture_mode=cfg,
        emit_events=False,
    )

    exp_v = alert.expected_verdict or "suspicious"
    pred_v = completed_inv.verdict or "suspicious"
    exp_s = alert.expected_severity or "medium"
    pred_s = completed_inv.severity or "medium"

    verdict_correct = pred_v == exp_v
    is_fp = exp_v == "false_positive" and pred_v != "false_positive"
    sev_exact = pred_s == exp_s
    sev_within1 = abs(SEVERITY_ORDER.get(pred_s, 1) - SEVERITY_ORDER.get(exp_s, 1)) <= 1

    # Recompute evidence quality with ground-truth expected_evidence_ids recall
    audit = completed_inv.verification_audit or {}
    hallucinated = int(audit.get("hallucinated_count", 0))
    ev_quality, eq_details = compute_evidence_quality(
        citation_audit={
            "total_cited": audit.get("total_cited", 0),
            "verified_citations": audit.get("verified_citations", []),
            "hallucinated_count": hallucinated,
            "citation_validity_rate": audit.get("citation_validity_rate", 0.0),
        },
        timeline=completed_inv.timeline or [],
        observed_evidence=completed_inv.observed_evidence or [],
        recommended_actions=completed_inv.recommended_actions or [],
        executive_summary=completed_inv.executive_summary or "",
        expected_evidence_ids=alert.expected_evidence_ids or [],
    )
    missed_indicators = int(eq_details.get("missed_indicators", 0))

    # Unnecessary escalation: benign scenario escalated to High/Critical or marked HITL required
    unnecessary_escalation = (exp_v == "false_positive") and (
        pred_s in ("high", "critical") or bool(completed_inv.requires_human_approval)
    )

    error_tags: List[str] = []
    if not verdict_correct:
        error_tags.append("incorrect_classification")
    if is_fp:
        error_tags.append("false_positive")
    if hallucinated > 0:
        error_tags.append("hallucinated_evidence")
    if missed_indicators > 0:
        error_tags.append("missed_indicators")
    if unnecessary_escalation:
        error_tags.append("unnecessary_escalation")

    case_row = EvaluationCaseResult(
        evaluation_run_id=run_id,
        scenario_id=alert.scenario_id or alert.id,
        alert_id=alert.id,
        category=alert.category,
        configuration=cfg,
        expected_verdict=exp_v,
        predicted_verdict=pred_v,
        expected_severity=exp_s,
        predicted_severity=pred_s,
        verdict_correct=verdict_correct,
        is_false_positive=is_fp,
        severity_exact_match=sev_exact,
        severity_within_one=sev_within1,
        confidence_score=float(completed_inv.confidence_score or 0.0),
        evidence_quality_score=ev_quality,
        hallucinated_citations=hallucinated,
        missed_indicators=missed_indicators,
        unnecessary_escalation=unnecessary_escalation,
        tool_calls_count=int(completed_inv.tool_calls_count or 0),
        duration_seconds=float(completed_inv.duration_seconds or 0.0),
        error_tags=error_tags,
        investigation_id=completed_inv.id,
        details={
            "indicator_recall": eq_details.get("indicator_recall"),
            "hallucinated_ids": audit.get("hallucinated_citations", []),
            "executive_summary": (completed_inv.executive_summary or "")[:300],
        },
    )
    db.add(case_row)
    db.commit()
    db.refresh(case_row)
    return case_row


def _evaluate_case_with_retries(
    db: Session,
    run_id: str,
    alert: Alert,
    cfg: str,
    max_attempts: int,
    retry_delay_sec: float,
) -> tuple[Optional[EvaluationCaseResult], Optional[str]]:
    """Run one benchmark case, retrying transient LLM failures (e.g., free-tier HTTP 429).

    Returns (case_result, None) on success or (None, error_message) once retries are exhausted,
    so one flaky case never aborts the whole comparative benchmark.
    """
    last_error = ""
    for attempt in range(1, max_attempts + 1):
        try:
            return _evaluate_single_case(db, run_id, alert, cfg), None
        except Exception as exc:  # noqa: BLE001 - every failure is recorded, not hidden
            db.rollback()
            last_error = str(exc)
            if attempt < max_attempts:
                time.sleep(retry_delay_sec * attempt)
    return None, last_error[:500]


def run_evaluation_cases(
    run_id: str,
    alert_ids: List[str],
    configurations: List[str],
    max_attempts: Optional[int] = None,
    case_delay_sec: Optional[float] = None,
    progress_callback=None,
) -> Dict[str, Any]:
    """Execute every (configuration x scenario) case of an EvaluationRun and persist metrics.

    Shared by the background API worker and the headless CLI (`scripts/run_evaluation.py`).
    Failed cases are excluded from accuracy metrics and listed under `failed_cases`.
    """
    attempts = max_attempts if max_attempts is not None else settings.eval_max_attempts
    delay = case_delay_sec if case_delay_sec is not None else settings.eval_case_delay_seconds
    worker_db = SessionLocal()
    collected: List[EvaluationCaseResult] = []
    failed: List[Dict[str, Any]] = []
    try:
        total = len(alert_ids) * len(configurations)
        done = 0
        for cfg in configurations:
            for aid in alert_ids:
                a_obj = worker_db.get(Alert, aid)
                if not a_obj:
                    continue
                case_res, err = _evaluate_case_with_retries(
                    worker_db, run_id, a_obj, cfg, attempts, retry_delay_sec=max(delay, 5.0)
                )
                done += 1
                if case_res is not None:
                    collected.append(case_res)
                else:
                    failed.append(
                        {"configuration": cfg, "scenario_id": a_obj.scenario_id or aid, "error": err}
                    )
                if progress_callback:
                    progress_callback(done, total, cfg, a_obj.scenario_id or aid, err)

                run_obj = worker_db.get(EvaluationRun, run_id)
                if run_obj:
                    run_obj.completed_cases = done
                    metrics = _aggregate_metrics(collected, configurations)
                    metrics["failed_cases"] = failed
                    run_obj.summary_metrics = metrics
                    worker_db.commit()
                if delay > 0 and done < total:
                    time.sleep(delay)

        run_obj = worker_db.get(EvaluationRun, run_id)
        metrics = _aggregate_metrics(collected, configurations)
        metrics["failed_cases"] = failed
        if run_obj:
            run_obj.status = "completed" if not failed else "completed_with_errors"
            if failed and not collected:
                run_obj.status = "failed"
                run_obj.error_message = failed[-1]["error"]
            run_obj.completed_at = datetime.now(timezone.utc)
            run_obj.summary_metrics = metrics
            worker_db.commit()
        return metrics
    except Exception as exc:
        run_obj = worker_db.get(EvaluationRun, run_id)
        if run_obj:
            run_obj.status = "failed"
            run_obj.error_message = str(exc)
            run_obj.completed_at = datetime.now(timezone.utc)
            worker_db.commit()
        raise
    finally:
        worker_db.close()


def create_evaluation_run(
    db: Session,
    name: str,
    configurations: List[str],
    scenario_ids: Optional[List[str]] = None,
) -> tuple[EvaluationRun, List[str]]:
    """Create the EvaluationRun row and return it with the ordered benchmark alert IDs."""
    query = db.query(Alert).filter(Alert.is_benchmark_scenario == True)  # noqa: E712
    if scenario_ids:
        query = query.filter(Alert.scenario_id.in_(scenario_ids))
    alerts = query.order_by(Alert.id.asc()).all()
    if not alerts:
        raise ValueError("No labeled benchmark scenarios matched the selection.")

    run_id = f"BENCH-{uuid.uuid4().hex[:8].upper()}"
    run = EvaluationRun(
        id=run_id,
        name=name,
        status="running",
        llm_provider=settings.llm_provider,
        llm_model=settings.llm_model,
        configurations=configurations,
        scenario_ids=[a.scenario_id or a.id for a in alerts],
        total_cases=len(alerts) * len(configurations),
        completed_cases=0,
        summary_metrics={},
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run, [a.id for a in alerts]


def start_evaluation_run_async(
    db: Session,
    name: str,
    configurations: List[str],
    scenario_ids: Optional[List[str]] = None,
) -> EvaluationRun:
    """Create an EvaluationRun and execute all (configuration x scenario) cases in the background."""
    run, alert_ids = create_evaluation_run(db, name, configurations, scenario_ids)
    run_id = run.id

    def _worker():
        try:
            run_evaluation_cases(run_id, alert_ids, configurations)
        except Exception:
            pass  # Failure already persisted on the EvaluationRun row

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    return run
