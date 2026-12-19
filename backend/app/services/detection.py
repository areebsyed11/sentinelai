"""Runs the Sigma detection engine over the telemetry lake and stores the resulting alerts."""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.data.store import compact, get_store, load_ground_truth, parse_ts
from app.detection.sigma import AlertGroup, get_engine, group_detections
from app.models import Alert


def _primary_entity(group: AlertGroup) -> str:
    ents = group.primary.entities()
    for key in ("users", "hosts", "ips"):
        vals = sorted(ents[key])
        if vals:
            return vals[0] if len(vals) == 1 else f"{vals[0]} +{len(vals) - 1}"
    return ""


def detection_payload(group: AlertGroup) -> List[Dict[str, Any]]:
    out = []
    for d in group.detections:
        out.append({"rule_id": d.rule.rule_id, "rule_name": d.rule.name, "title": d.rule.title, "level": d.rule.level,
                    "description": d.rule.raw.get("description", ""), "attack_ids": d.rule.attack_ids,
                    "summary": d.summary(), "event_ids": d.event_ids, "first": d.first.isoformat().replace("+00:00", "Z"),
                    "last": d.last.isoformat().replace("+00:00", "Z")})
    return out


def run_detection(db: Session) -> Dict[str, Any]:
    store = get_store()
    gt = load_ground_truth()
    groups = group_detections(get_engine().run(store.events))
    created = updated = 0
    for i, g in enumerate(groups):
        aid = f"ALR-{i + 1:04d}"
        prim = g.primary
        sids = Counter(gt["event_scenario"].get(e) for e in g.event_ids())
        sids.pop(None, None)
        attack = sorted({a for d in g.detections for a in d.rule.attack_ids})
        values = dict(
            title=f"{prim.rule.title} · {_primary_entity(g)}".strip(" ·"),
            severity=prim.rule.level if prim.rule.level != "informational" else "low",
            category=prim.rule.meta.get("category", "other"),
            first_seen=g.first.isoformat().replace("+00:00", "Z"),
            last_seen=g.last.isoformat().replace("+00:00", "Z"),
            entities=g.entities(), detections=detection_payload(g), event_ids=g.event_ids(), attack_ids=attack,
            scenario_id=sids.most_common(1)[0][0] if sids else None,
        )
        row = db.get(Alert, aid)
        if row is None:
            db.add(Alert(id=aid, status="new", **values))
            created += 1
        else:
            for k, v in values.items():
                setattr(row, k, v)
            updated += 1
    db.commit()
    return {"alerts": len(groups), "created": created, "updated": updated}


def triggering_events(alert: Alert, per_detection: int = 3, cap: int = 10) -> List[Dict[str, Any]]:
    store = get_store()
    chosen: List[str] = []
    for d in alert.detections:
        ids = d["event_ids"]
        pick = ids[: per_detection - 1] + ids[-1:] if len(ids) > per_detection else ids
        for eid in pick:
            if eid not in chosen:
                chosen.append(eid)
    chosen = chosen[:cap]
    evs = store.get_events(chosen)
    evs.sort(key=lambda e: e["timestamp"])
    return evs


def alert_context(alert: Alert) -> Dict[str, Any]:
    """The alert as an analyst (or agent) sees it in the SIEM: no labels, triggering events included."""
    first, last = parse_ts(alert.first_seen), parse_ts(alert.last_seen)
    window = None
    if first:
        window = {"start": (first - timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "end": ((last or first) + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ")}
    return {
        "default_window": window,
        "alert_id": alert.id,
        "title": alert.title,
        "severity": alert.severity,
        "first_seen": alert.first_seen,
        "last_seen": alert.last_seen,
        "entities": alert.entities,
        "detections": [{"rule": d["title"], "level": d["level"], "summary": d["summary"], "attack_tags": d["attack_ids"],
                        "event_count": len(d["event_ids"])} for d in alert.detections],
        "triggering_events": [compact(e, 500) for e in triggering_events(alert)],
    }
