"""Alert management endpoints: list, filter, inspect, submit custom alerts, and preview correlated logs."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.config import settings
from app.data.seed_data import load_dataset, seed_alerts_in_db
from app.database import get_db
from app.models import Alert, Investigation
from app.services.visibility import exclude_benchmark_runs
from app.schemas import AlertCreate, AlertOut
from app.tools.log_tools import correlate_events_and_build_timeline

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


def _enrich_alert(alert: Alert, db: Session) -> AlertOut:
    latest = (
        exclude_benchmark_runs(db.query(Investigation))
        .filter(Investigation.alert_id == alert.id)
        .order_by(Investigation.started_at.desc())
        .first()
    )
    out = AlertOut.model_validate(alert)
    if latest:
        out.latest_investigation_id = latest.id
        out.latest_verdict = latest.verdict
        out.latest_severity = latest.severity
        out.latest_confidence = latest.confidence_score
        out.latest_approval_status = latest.approval_status
    return out


@router.get("", response_model=List[AlertOut])
def list_alerts(
    category: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    query = db.query(Alert)
    if category and category != "all":
        query = query.filter(Alert.category == category)
    if status and status != "all":
        query = query.filter(Alert.status == status)
    alerts = query.order_by(Alert.created_at.desc(), Alert.id.asc()).all()
    alerts = [a for a in alerts if settings.is_scenario_visible(a.scenario_id, bool(a.is_benchmark_scenario))]

    if search and search.strip():
        q = search.strip().lower()
        alerts = [
            a
            for a in alerts
            if q in a.title.lower()
            or q in a.description.lower()
            or q in (a.affected_user or "").lower()
            or q in (a.affected_host or "").lower()
            or q in (a.source_ip or "").lower()
            or q in a.id.lower()
        ]
    return [_enrich_alert(a, db) for a in alerts]


@router.get("/entities")
def list_known_entities():
    """Known users, hosts, IPs and indicators from the synthetic dataset, for the custom-alert dropdowns."""
    users = [
        {
            "value": u["username"],
            "label": f"{u['username']} — {u.get('full_name', '')} ({u.get('department', '')})",
            "hosts": u.get("assigned_hosts", []),
        }
        for u in load_dataset("users")
    ]
    hosts = [
        {
            "value": a["hostname"],
            "label": f"{a['hostname']} — {a.get('asset_type', '')}, {a.get('criticality', '')} criticality",
            "ip": a.get("ip_address"),
        }
        for a in load_dataset("assets")
    ]

    iocs = load_dataset("ioc_feed")
    ip_labels: dict[str, str] = {}
    for i in iocs:
        if i.get("type") == "ip":
            ip_labels[i["indicator"]] = f"{i['indicator']} — {i.get('reputation', '')}: {i.get('category', '')}"
    for name in ("auth_logs", "network_logs", "endpoint_logs"):
        for e in load_dataset(name):
            for key in ("source_ip", "destination_ip"):
                ip = e.get(key)
                if ip and ip not in ip_labels:
                    ip_labels[ip] = f"{ip} — seen in logs"
    ips = [{"value": ip, "label": label} for ip, label in sorted(ip_labels.items())]

    indicators = [
        {"value": i["indicator"], "label": f"{i['indicator']} — {i.get('type', '')}, {i.get('reputation', '')}"}
        for i in iocs
        if i.get("type") != "ip"
    ]
    return {"users": users, "hosts": hosts, "ips": ips, "indicators": indicators}


@router.get("/{alert_id}", response_model=AlertOut)
def get_alert(alert_id: str, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found.")
    return _enrich_alert(alert, db)


@router.post("", response_model=AlertOut, status_code=201)
def create_alert(payload: AlertCreate, db: Session = Depends(get_db)):
    alert_id = f"ALT-USR-{uuid.uuid4().hex[:6].upper()}"
    ts = payload.timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    alert = Alert(
        id=alert_id,
        scenario_id=None,
        title=payload.title,
        category=payload.category,
        source_system=payload.source_system,
        initial_severity=payload.initial_severity,
        description=payload.description,
        timestamp=ts,
        affected_user=payload.affected_user,
        affected_host=payload.affected_host,
        source_ip=payload.source_ip,
        destination_ip=payload.destination_ip,
        indicators=payload.indicators,
        raw_alert_payload=payload.raw_alert_payload or payload.model_dump(),
        is_benchmark_scenario=False,
        status="open",
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return _enrich_alert(alert, db)


@router.get("/{alert_id}/related-logs")
def preview_related_logs(alert_id: str, db: Session = Depends(get_db)):
    """Read-only preview of correlated logs matching this alert's entities."""
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found.")
    return correlate_events_and_build_timeline(
        user=alert.affected_user,
        host=alert.affected_host,
        source_ip=alert.source_ip,
        destination_ip=alert.destination_ip,
        indicators=alert.indicators or [],
        reference_timestamp=alert.timestamp,
        window_hours=0.5,
    )


@router.post("/reseed")
def reseed_scenarios(db: Session = Depends(get_db)):
    """Ensure all 15 built-in labeled scenarios exist in SQLite."""
    count = seed_alerts_in_db(db, force_reset=False)
    return {"status": "ok", "inserted_count": count}
