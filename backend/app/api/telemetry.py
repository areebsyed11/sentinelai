"""Threat hunting over the telemetry lake with HQL, plus the context directory (users, assets, tickets, intel)."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException

from app.data.store import get_store, parse_ts, ui_event
from app.query.hql import FIELD_ALIASES, KNOWN_FIELDS, HQLError, compile_query
from app.tools.registry import HQL_HELP

router = APIRouter(prefix="/api/telemetry", tags=["telemetry"])


def _hql(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except HQLError as exc:
        raise HTTPException(400, {"error": str(exc), "hint": getattr(exc, "hint", None)}) from exc


@router.get("/search")
def search(q: str = "*", start: Optional[str] = None, end: Optional[str] = None, limit: int = 100,
           newest: bool = True) -> Dict[str, Any]:
    res = _hql(get_store().search, q or "*", start, end, limit=min(limit, 200), newest_first=newest)
    return {"total": res["total"], "events": [ui_event(e, 600) for e in res["events"]]}


@router.get("/aggregate")
def aggregate(q: str = "*", group_by: str = "source", start: Optional[str] = None, end: Optional[str] = None,
              top: int = 15) -> Dict[str, Any]:
    fields = [f.strip() for f in group_by.split(",") if f.strip()]
    return _hql(get_store().aggregate, q or "*", fields, start, end, top=min(top, 50))


@router.get("/histogram")
def histogram(q: str = "*", start: Optional[str] = None, end: Optional[str] = None, bucket_minutes: int = 60) -> Dict[str, Any]:
    """Event counts per time bucket, split by source, for the hunt timeline."""
    store = get_store()
    pred = _hql(compile_query, q or "*")
    s, e = parse_ts(start), parse_ts(end)
    size = max(1, bucket_minutes) * 60
    counts: Dict[int, Counter] = defaultdict(Counter)
    total = 0
    for ts, ev in zip(store._ts, store.events):  # noqa: SLF001 - read-only access to the parsed index
        if (s and ts < s) or (e and ts > e) or not pred(ev):
            continue
        total += 1
        counts[int(ts.timestamp()) // size * size][ev["source"]] += 1
    sources = sorted({src for c in counts.values() for src in c})
    buckets = [{"t": k, **{src: c.get(src, 0) for src in sources}} for k, c in sorted(counts.items())]
    return {"total": total, "bucket_seconds": size, "sources": sources, "buckets": buckets}


@router.get("/fields")
def fields() -> Dict[str, Any]:
    return {"fields": sorted(KNOWN_FIELDS), "aliases": FIELD_ALIASES, "help": HQL_HELP}


@router.get("/stats")
def stats() -> Dict[str, Any]:
    store = get_store()
    by_source = Counter(e["source"] for e in store.events)
    by_day: Dict[str, Counter] = defaultdict(Counter)
    for e in store.events:
        by_day[e["timestamp"][:10]][e["source"]] += 1
    return {"total": len(store.events), "by_source": dict(by_source),
            "by_day": [{"day": d, **dict(c)} for d, c in sorted(by_day.items())],
            "start": store.events[0]["timestamp"], "end": store.events[-1]["timestamp"]}


@router.get("/events/{event_id}")
def event(event_id: str) -> Dict[str, Any]:
    ev = get_store().by_id.get(event_id.upper())
    if ev is None:
        raise HTTPException(404, "Event not found")
    return ev


@router.get("/record/{record_id}")
def record(record_id: str) -> Dict[str, Any]:
    """Any citable record: an event, a context record (user, asset, ticket, travel, IOC, history) or a KB entry."""
    rid = record_id.strip().upper()
    store = get_store()
    if rid in store.by_id:
        return {"kind": "event", "id": rid, "data": store.by_id[rid]}
    for k, v in store.context_by_id.items():
        if k.upper() == rid:
            kind = {"USR": "user", "AST": "asset", "CHG": "ticket", "HD": "ticket", "HR": "ticket", "TRV": "travel",
                    "IOC": "ioc", "HIST": "history"}.get(rid.split("-")[0], "record")
            return {"kind": kind, "id": k, "data": v}
    from app.rag.knowledge_base import get_kb

    kb = get_kb().get(rid)
    if kb:
        return {"kind": kb.get("type", "kb"), "id": kb["id"], "data": kb}
    raise HTTPException(404, "Record not found")


@router.get("/directory")
def directory() -> Dict[str, Any]:
    store = get_store()
    return {"users": store.users, "assets": store.assets, "tickets": store.tickets, "travel": store.travel,
            "iocs": store.iocs, "history": store.history}


@router.get("/entity")
def entity(name: str, limit: int = 200) -> Dict[str, Any]:
    """Everything about one entity (user, host or IP): profile and activity, for entity pages."""
    store = get_store()
    profile = store.user(name) or store.asset(name)
    events = store.timeline([name], None, None, limit=limit)
    by_source = Counter(e["source"] for e in events)
    return {"name": name, "profile": profile, "ioc": store.ioc(name), "history": store.history_for(name),
            "travel": store.travel_for(name) if profile and "username" in profile else [],
            "event_count": len(events), "by_source": dict(by_source),
            "events": [ui_event(e, 300) for e in events[-limit:]]}


@router.get("/kb")
def kb_search(q: str, kind: Optional[str] = None, top_k: int = 8) -> List[Dict[str, Any]]:
    from app.rag.knowledge_base import get_kb

    return get_kb().search(q, kind=kind, top_k=min(top_k, 20))
