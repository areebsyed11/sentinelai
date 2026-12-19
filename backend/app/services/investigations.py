"""Creates, executes, streams and resumes investigations."""

from __future__ import annotations

import asyncio
import json
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Dict, List, Optional

from langgraph.types import Command
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.agents.graph import PIPELINES, Run, drop_run, get_graph, register_run
from app.config import settings
from app.data.store import compact, get_store
from app.db import SessionLocal, session_scope
from app.guardrails.injection import screen_records
from app.llm.runtime import UsageMeter, set_meter
from app.models import Alert, Investigation, InvestigationEvent, as_dict
from app.rag.knowledge_base import get_case_memory
from app.services.detection import alert_context
from app.tools.runtime import EvidenceItem, EvidenceLedger, ToolContext, use_context

EXECUTOR = ThreadPoolExecutor(max_workers=3, thread_name_prefix="investigation")
TERMINAL = {"completed", "failed"}


def new_id() -> str:
    return "INV-" + uuid.uuid4().hex[:10].upper()


class EventSink:
    """Persists trace events; SSE clients poll them by sequence number."""

    def __init__(self, inv_id: str, start_seq: int = 0) -> None:
        self.inv_id = inv_id
        self.seq = start_seq
        self.lock = threading.Lock()

    def __call__(self, kind: str, data: Dict[str, Any]) -> None:
        with self.lock:
            self.seq += 1
            seq = self.seq
        try:
            payload = json.loads(json.dumps(data, default=str))
        except (TypeError, ValueError):
            payload = {"repr": str(data)[:2000]}
        try:
            with session_scope() as db:
                db.add(InvestigationEvent(investigation_id=self.inv_id, seq=seq, ts_ms=int(time.time() * 1000), kind=kind,
                                          agent=payload.get("agent"), data=payload))
        except Exception:  # noqa: BLE001 - tracing must never break an investigation
            pass


def create_investigation(db: Session, alert: Alert, pipeline: str, models: Optional[Dict[str, str]] = None,
                         interactive: bool = True, experiment_id: Optional[str] = None,
                         guardrails: Optional[str] = None) -> Investigation:
    if pipeline not in PIPELINES:
        raise ValueError(f"Unknown pipeline '{pipeline}'")
    resolved = settings.agent_models(models)
    inv = Investigation(id=new_id(), alert_id=alert.id, pipeline=pipeline, interactive=interactive, models=resolved,
                        primary_model=resolved["orchestrator"], status="queued", experiment_id=experiment_id,
                        guardrails=guardrails or settings.guardrails)
    db.add(inv)
    if interactive:
        alert.status = "investigating"
        alert.latest_investigation_id = inv.id
    db.commit()
    return inv


def _seed_ledger(ctx: ToolContext, alert_ctx: Dict[str, Any]) -> None:
    store = get_store()
    for ev in alert_ctx["triggering_events"]:
        full = store.by_id.get(ev["event_id"], ev)
        ctx.ledger.add(EvidenceItem(id=ev["event_id"], kind="event", title=f"{full['source']} {full['event_action']}",
                                    summary=str(full.get("message", ""))[:240], data=compact(full, 600), agent="siem",
                                    tool="alert", timestamp=full.get("timestamp")))


def _persist(inv_id: str, state: Dict[str, Any], meter: UsageMeter, ctx: ToolContext, status: str,
             duration_ms: Optional[int], error: Optional[str] = None) -> None:
    usage = meter.totals()
    with session_scope() as db:
        inv = db.get(Investigation, inv_id)
        if inv is None:
            return
        report = state.get("report")
        inv.status = status
        inv.report = report
        inv.raw_report = state.get("raw_report")
        inv.plan = state.get("plan")
        inv.findings = state.get("completed")
        inv.critic_reviews = state.get("critic_reviews")
        inv.route_log = state.get("route_log")
        if ctx.ledger.items():
            inv.ledger = [{"id": i.id, "kind": i.kind, "title": i.title, "summary": i.summary, "agent": i.agent,
                           "tool": i.tool, "timestamp": i.timestamp, "data": i.data} for i in ctx.ledger.items()]
        if usage["llm_calls"] or not inv.usage:
            inv.usage = usage
            inv.llm_calls = usage["llm_calls"]
            inv.input_tokens = usage["input_tokens"]
            inv.output_tokens = usage["output_tokens"]
        if ctx.tool_calls:
            inv.tool_calls = ctx.tool_calls
        if duration_ms is not None:
            inv.duration_ms = duration_ms
        inv.error = error
        if report:
            inv.verdict = report.get("analyst_verdict") or report.get("verdict")
            inv.severity = report.get("severity")
            inv.confidence = report.get("confidence")
            inv.hitl_required = bool(report.get("hitl", {}).get("required"))
        if status in TERMINAL:
            inv.finished_at = datetime.now(timezone.utc)
        if inv.interactive:
            alert = db.get(Alert, inv.alert_id)
            if alert is not None and alert.latest_investigation_id == inv.id:
                alert.status = {"awaiting_approval": "awaiting_approval", "completed": "closed",
                                "failed": "new"}.get(status, "investigating")


def execute(inv_id: str, use_case_memory: Optional[bool] = None) -> Dict[str, Any]:
    """Run an investigation synchronously until it finishes or pauses for analyst approval."""
    db = SessionLocal()
    try:
        inv = db.get(Investigation, inv_id)
        alert = db.get(Alert, inv.alert_id)
        actx = alert_context(alert)
        actx["investigation_id"] = inv.id
        guard_mode = inv.guardrails
        screened, flags = screen_records(actx["triggering_events"], guard_mode)
        actx["triggering_events"] = screened
        pipeline, interactive, models = inv.pipeline, inv.interactive, dict(inv.models)
        inv.status = "running"
        db.commit()
        start_seq = db.scalar(select(func.max(InvestigationEvent.seq)).where(
            InvestigationEvent.investigation_id == inv_id)) or 0
    finally:
        db.close()

    sink = EventSink(inv_id, start_seq)
    memory = settings.case_memory if use_case_memory is None else use_case_memory
    ctx = ToolContext(alert=actx, ledger=EvidenceLedger(), emit=sink, guard_mode=guard_mode,
                      use_case_memory=memory and interactive)
    for f in flags:
        f["agent"] = "siem"
        ctx.guard_flags.append(f)
    _seed_ledger(ctx, actx)
    meter = UsageMeter()
    register_run(inv_id, Run(ctx=ctx, meter=meter, emit=sink))
    graph = get_graph(pipeline, interactive)
    config = {"configurable": {"thread_id": inv_id}, "recursion_limit": 80}
    initial = {"investigation_id": inv_id, "pipeline": pipeline, "interactive": interactive, "alert": actx,
               "models": models}
    sink("status", {"status": "running", "pipeline": pipeline, "models": models, "guardrails": guard_mode})
    for f in flags:
        sink("guardrail_flag", f)
    t0 = time.perf_counter()
    tok = set_meter(meter)
    try:
        with use_context(ctx):
            result = graph.invoke(initial, config=config)
        duration = int((time.perf_counter() - t0) * 1000)
        if interactive:
            snap = graph.get_state(config)
            state = dict(snap.values)
            paused = bool(snap.next)
        else:
            state, paused = dict(result), False
        status = "awaiting_approval" if paused else "completed"
        _persist(inv_id, state, meter, ctx, status, duration)
        sink("status", {"status": status, "duration_ms": duration})
        return state
    except Exception as exc:  # noqa: BLE001
        duration = int((time.perf_counter() - t0) * 1000)
        msg = f"{type(exc).__name__}: {str(exc)[:1500]}"
        partial: Dict[str, Any] = {}
        if interactive:
            try:
                partial = dict(graph.get_state(config).values)
            except Exception:  # noqa: BLE001
                partial = {}
        _persist(inv_id, partial, meter, ctx, "failed", duration, error=msg)
        sink("status", {"status": "failed", "error": msg})
        raise
    finally:
        set_meter(None)
        if not interactive:
            drop_run(inv_id)


def start_async(inv_id: str) -> None:
    def job() -> None:
        try:
            execute(inv_id)
        except Exception:  # noqa: BLE001 - already persisted as failed
            pass

    EXECUTOR.submit(job)


def submit_decision(inv_id: str, decision: Dict[str, Any]) -> None:
    """Resume a paused investigation with the analyst's decision (LangGraph Command(resume=...))."""

    def job() -> None:
        graph = None
        db = SessionLocal()
        try:
            inv = db.get(Investigation, inv_id)
            pipeline = inv.pipeline
            start_seq = db.scalar(select(func.max(InvestigationEvent.seq)).where(
                InvestigationEvent.investigation_id == inv_id)) or 0
        finally:
            db.close()
        sink = EventSink(inv_id, start_seq)
        sink("analyst_decision", decision)
        from app.agents.graph import RUNS

        run = RUNS.get(inv_id)
        if run is None:
            run = Run(ctx=ToolContext(alert={}, ledger=EvidenceLedger()), meter=UsageMeter(), emit=sink)
            register_run(inv_id, run)
        else:
            run.emit = sink
        graph = get_graph(pipeline, True)
        config = {"configurable": {"thread_id": inv_id}}
        try:
            graph.invoke(Command(resume=decision), config=config)
            state = dict(graph.get_state(config).values)
            _persist(inv_id, state, UsageMeter(), run.ctx, "completed", None)
            sink("status", {"status": "completed"})
            remember_case(inv_id)
        except Exception as exc:  # noqa: BLE001
            _persist(inv_id, {}, UsageMeter(), run.ctx, "failed", None, error=f"Resume failed: {exc}")
            sink("status", {"status": "failed", "error": str(exc)[:500]})
        finally:
            drop_run(inv_id)

    EXECUTOR.submit(job)


def remember_case(inv_id: str) -> None:
    """Store an analyst-reviewed investigation in long-term case memory."""
    with session_scope() as db:
        inv = db.get(Investigation, inv_id)
        if inv is None or not inv.report:
            return
        alert = db.get(Alert, inv.alert_id)
        r = inv.report
        decision = r.get("analyst_decision") or {}
        verdict = r.get("analyst_verdict") or r.get("verdict")
        if decision.get("verdict_override") and alert is not None:
            alert.analyst_verdict = decision["verdict_override"]
        text = (f"Alert: {alert.title if alert else inv.alert_id}. Entities: {json.dumps(alert.entities if alert else {})}. "
                f"Final verdict: {verdict} ({r.get('severity')}). Analyst decision: {decision.get('decision')} "
                f"{('- notes: ' + decision.get('notes', '')) if decision.get('notes') else ''}. "
                f"Summary: {r.get('executive_summary', '')}")
    try:
        get_case_memory().remember(inv_id, text, {"verdict": verdict, "severity": r.get("severity"),
                                                   "analyst_decision": decision.get("decision"),
                                                   "alert_id": inv.alert_id,
                                                   "category": alert.category if alert else None})
    except Exception:  # noqa: BLE001
        pass


def investigation_view(inv: Investigation, light: bool = False) -> Dict[str, Any]:
    exclude = ("raw_report", "ledger", "findings", "critic_reviews", "plan", "route_log") if light else ()
    d = as_dict(inv, exclude=exclude)
    if light and inv.report:
        d.pop("report", None)
        d["summary"] = inv.report.get("executive_summary", "")[:300]
    return d


def events_after(db: Session, inv_id: str, after: int = 0, limit: int = 500) -> List[Dict[str, Any]]:
    rows = db.scalars(select(InvestigationEvent).where(InvestigationEvent.investigation_id == inv_id,
                                                       InvestigationEvent.seq > after)
                      .order_by(InvestigationEvent.seq).limit(limit)).all()
    return [{"seq": r.seq, "ts_ms": r.ts_ms, "kind": r.kind, "agent": r.agent, "data": r.data} for r in rows]


async def stream_events(inv_id: str, after: int = 0) -> AsyncIterator[Dict[str, Any]]:
    last = after
    idle_after_done = 0
    while True:
        db = SessionLocal()
        try:
            rows = events_after(db, inv_id, last)
            inv = db.get(Investigation, inv_id)
            status = inv.status if inv else "failed"
        finally:
            db.close()
        for r in rows:
            last = r["seq"]
            yield {"event": "trace", "id": str(r["seq"]), "data": json.dumps(r, default=str)}
        if status in TERMINAL or status == "awaiting_approval":
            idle_after_done += 1
            if idle_after_done > 3:
                yield {"event": "end", "data": json.dumps({"status": status})}
                return
        await asyncio.sleep(0.4)
