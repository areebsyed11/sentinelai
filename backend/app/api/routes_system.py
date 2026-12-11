"""System status, SOC overview KPIs, LLM configuration/testing, and interactive RAG Knowledge Base endpoints."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.config import settings, update_runtime_llm_settings
from app.database import get_db
from app.llm_provider import get_llm_status, test_llm_connection
from app.models import Alert, EvaluationRun, Investigation
from app.services.visibility import dashboard_investigations, exclude_benchmark_runs
from app.rag.knowledge_base import get_knowledge_base
from app.schemas import LLMSettingsUpdate

router = APIRouter(prefix="/api/system", tags=["system"])


@router.get("/health")
def health_check():
    kb = get_knowledge_base()
    llm = get_llm_status()
    return {
        "status": "ok",
        "mode": "read_only_sandbox",
        "live_containment_enabled": False,
        "llm": llm,
        "knowledge_base": {
            "embedding_backend": kb.embedding_backend,
            "total_documents": kb.collection.count(),
        },
    }


@router.get("/overview")
def soc_overview_stats(db: Session = Depends(get_db)):
    """Aggregate real-time KPIs from SQLite for the SOC Overview dashboard."""
    alerts = [a for a in db.query(Alert).all() if settings.is_scenario_visible(a.scenario_id, bool(a.is_benchmark_scenario))]
    invs = dashboard_investigations(
        exclude_benchmark_runs(db.query(Investigation)).order_by(Investigation.started_at.desc()).all(), db
    )
    pending_approvals = sum(
        1 for i in invs if i.requires_human_approval and i.approval_status == "pending"
    )
    completed = [i for i in invs if i.status in ("completed", "awaiting_approval")]

    verdict_counts = {"confirmed_incident": 0, "suspicious": 0, "false_positive": 0}
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for i in completed:
        if i.verdict in verdict_counts:
            verdict_counts[i.verdict] += 1
        if i.severity in severity_counts:
            severity_counts[i.severity] += 1

    avg_duration = (
        round(sum(i.duration_seconds or 0 for i in completed) / len(completed), 2)
        if completed
        else 0.0
    )
    avg_quality = (
        round(sum(i.evidence_quality_score or 0 for i in completed) / len(completed), 1)
        if completed
        else 0.0
    )

    category_counts: dict[str, int] = {}
    for a in alerts:
        category_counts[a.category] = category_counts.get(a.category, 0) + 1

    latest_eval = db.query(EvaluationRun).order_by(EvaluationRun.started_at.desc()).first()

    return {
        "total_alerts": len(alerts),
        "open_alerts": sum(1 for a in alerts if a.status == "open"),
        "total_investigations": len(invs),
        "completed_investigations": len(completed),
        "pending_approvals": pending_approvals,
        "avg_investigation_time_sec": avg_duration,
        "avg_evidence_quality": avg_quality,
        "verdict_distribution": verdict_counts,
        "severity_distribution": severity_counts,
        "alert_categories": category_counts,
        "latest_evaluation_run_id": latest_eval.id if latest_eval else None,
        "llm": get_llm_status(),
        "kb_documents": get_knowledge_base().collection.count(),
    }


@router.get("/llm")
def get_llm_config():
    return get_llm_status()


@router.put("/llm")
def update_llm_config(payload: LLMSettingsUpdate):
    update_runtime_llm_settings(
        provider=payload.llm_provider,
        model=payload.llm_model,
        temperature=payload.llm_temperature,
        api_key=payload.api_key,
        ollama_base_url=payload.ollama_base_url,
        openai_base_url=payload.openai_base_url,
        max_critic_loops=payload.max_critic_loops,
        hitl_confidence_threshold=payload.hitl_confidence_threshold,
        persist_to_env=True,
    )
    return get_llm_status()


@router.post("/llm/test")
def test_llm_connectivity():
    ok, message = test_llm_connection()
    return {"connected": ok, "message": message}


@router.get("/kb")
def get_kb_stats():
    return get_knowledge_base().get_stats()


@router.get("/kb/search")
def search_kb_live(
    q: str = Query(..., min_length=2),
    source_type: Optional[str] = Query(default=None, description="mitre_attack | cve"),
    top_k: int = Query(default=6, ge=1, le=15),
):
    kb = get_knowledge_base()
    return {
        "query": q,
        "embedding_backend": kb.embedding_backend,
        "results": kb.search(query=q, top_k=top_k, source_type=source_type),
    }
