"""Human-in-the-Loop (HITL) approval queue and analyst review decision endpoints."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Alert, HumanApproval, Investigation
from app.services.visibility import dashboard_investigations, exclude_benchmark_runs
from app.schemas import HumanApprovalCreate, HumanApprovalOut, InvestigationDetailOut

router = APIRouter(prefix="/api/approvals", tags=["approvals"])


@router.get("", response_model=List[InvestigationDetailOut])
def list_approval_queue(
    status: Optional[str] = Query(default="pending", description="pending | approved | modified | rejected | all"),
    db: Session = Depends(get_db),
):
    query = exclude_benchmark_runs(db.query(Investigation)).filter(Investigation.requires_human_approval == True)  # noqa: E712
    if status and status != "all":
        query = query.filter(Investigation.approval_status == status)
    items = dashboard_investigations(query.order_by(Investigation.started_at.desc()).all(), db)

    results: List[InvestigationDetailOut] = []
    for inv in items:
        alert = db.get(Alert, inv.alert_id)
        out = InvestigationDetailOut.model_validate(inv)
        if alert:
            out.alert_title = alert.title
            out.alert_category = alert.category
        results.append(out)
    return results


@router.post("/{investigation_id}/review", response_model=HumanApprovalOut, status_code=201)
def submit_human_review(
    investigation_id: str,
    payload: HumanApprovalCreate,
    db: Session = Depends(get_db),
):
    inv = db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail=f"Investigation '{investigation_id}' not found.")

    approval = HumanApproval(
        investigation_id=inv.id,
        reviewer_name=payload.reviewer_name,
        decision=payload.decision,
        override_verdict=payload.override_verdict,
        override_severity=payload.override_severity,
        approved_actions=payload.approved_actions,
        notes=payload.notes,
    )
    db.add(approval)

    # Apply human decision cleanly to investigation & alert status (still strictly read-only on infrastructure!)
    inv.approval_status = payload.decision
    inv.status = "completed"
    if payload.decision == "modified":
        if payload.override_verdict:
            inv.verdict = payload.override_verdict
        if payload.override_severity:
            inv.severity = payload.override_severity
    elif payload.decision == "rejected":
        if payload.override_verdict:
            inv.verdict = payload.override_verdict

    alert = db.get(Alert, inv.alert_id)
    if alert:
        alert.status = "resolved"

    db.commit()
    db.refresh(approval)
    return HumanApprovalOut.model_validate(approval)
