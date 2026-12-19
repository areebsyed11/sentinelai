"""Alert queue (SIEM detections grouped into alerts). Ground-truth labels are never exposed here."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.data.store import get_store, ui_event
from app.db import get_db
from app.models import Alert, Investigation
from app.services.detection import alert_context, run_detection, triggering_events
from app.services.investigations import investigation_view

router = APIRouter(prefix="/api/alerts", tags=["alerts"])
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def alert_row(a: Alert, inv: Optional[Investigation]) -> Dict[str, Any]:
    return {
        "id": a.id, "title": a.title, "severity": a.severity, "category": a.category, "status": a.status,
        "first_seen": a.first_seen, "last_seen": a.last_seen, "entities": a.entities, "attack_ids": a.attack_ids,
        "rules": [d["title"] for d in a.detections], "event_count": len(a.event_ids),
        "analyst_verdict": a.analyst_verdict,
        "latest_investigation": None if inv is None else {
            "id": inv.id, "status": inv.status, "verdict": inv.verdict, "severity": inv.severity,
            "confidence": inv.confidence, "pipeline": inv.pipeline, "model": inv.primary_model},
    }


@router.get("")
def list_alerts(status: Optional[str] = None, severity: Optional[str] = None, category: Optional[str] = None,
                q: Optional[str] = None, db: Session = Depends(get_db)) -> Dict[str, Any]:
    alerts = db.scalars(select(Alert)).all()
    inv_ids = [a.latest_investigation_id for a in alerts if a.latest_investigation_id]
    invs = {i.id: i for i in db.scalars(select(Investigation).where(Investigation.id.in_(inv_ids)))} if inv_ids else {}
    rows = []
    for a in alerts:
        if status and a.status != status:
            continue
        if severity and a.severity != severity:
            continue
        if category and a.category != category:
            continue
        if q:
            blob = f"{a.id} {a.title} {a.entities} {a.attack_ids}".lower()
            if q.lower() not in blob:
                continue
        rows.append(alert_row(a, invs.get(a.latest_investigation_id or "")))
    rows.sort(key=lambda r: r["first_seen"], reverse=True)
    facets = {"status": Counter(a.status for a in alerts), "severity": Counter(a.severity for a in alerts),
              "category": Counter(a.category for a in alerts)}
    return {"alerts": rows, "total": len(alerts), "facets": {k: dict(v) for k, v in facets.items()}}


@router.get("/{alert_id}")
def get_alert(alert_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    a = db.get(Alert, alert_id)
    if a is None:
        raise HTTPException(404, "Alert not found")
    inv = db.get(Investigation, a.latest_investigation_id) if a.latest_investigation_id else None
    invs = db.scalars(select(Investigation).where(Investigation.alert_id == alert_id,
                                                  Investigation.experiment_id.is_(None))
                      .order_by(Investigation.created_at.desc())).all()
    ctx = alert_context(a)
    return {**alert_row(a, inv), "detections": a.detections, "default_window": ctx["default_window"],
            "triggering_events": [ui_event(e, 500) for e in triggering_events(a)],
            "investigations": [investigation_view(i, light=True) for i in invs]}


@router.get("/{alert_id}/events")
def alert_events(alert_id: str, limit: int = 400, db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    a = db.get(Alert, alert_id)
    if a is None:
        raise HTTPException(404, "Alert not found")
    evs = get_store().get_events(a.event_ids[:limit])
    return [ui_event(e, 300) for e in sorted(evs, key=lambda e: e["timestamp"])]


@router.post("/redetect")
def redetect(db: Session = Depends(get_db)) -> Dict[str, Any]:
    return run_detection(db)
