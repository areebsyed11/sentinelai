"""LangGraph orchestration of SentinelAI's investigation pipelines.

Pipelines (all share the same deterministic finalisation, human review and response tail):

``multi_agent`` (full system)
    plan -> supervisor <-> {log_analyst, context, threat_intel} -> critic -(follow-ups)-> supervisor ... -> synthesize
    The Orchestrator plans hypotheses and tasks, then acts as a *supervisor* that routes dynamically: after
    each specialist returns it decides (LLM) which specialist to dispatch next or to finish. Specialists are
    ReAct tool-using agents sharing an evidence ledger (blackboard). The Critic audits the findings and can
    send targeted follow-up tasks back (reflection loop) before the Orchestrator synthesises the report.
``multi_agent_no_critic``
    Same, without the critic/reflection loop (ablation).
``single_agent``
    One generalist ReAct agent with every tool.
``single_prompt``
    One LLM call on the alert alone (no tools, no retrieval) - the naive baseline.

Tail: finalize (citation verification, ATT&CK grounding, hybrid confidence, HITL policy) -> human_review
(LangGraph ``interrupt()`` that pauses the graph until an analyst approves; state is checkpointed in SQLite so
it survives restarts) -> respond (simulated, read-only response actions).
"""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from app.agents import prompts
from app.agents.react import run_tool_agent
from app.agents.schemas import CriticReview, Findings, Plan, Report, RouteDecision
from app.agents.scoring import finalise_report, verify_citations
from app.config import settings
from app.llm.runtime import UsageMeter, agent_scope, structured
from app.tools.registry import ALL_TOOLS, CONTEXT_TOOLS, INTEL_TOOLS, LOG_TOOLS
from app.tools.runtime import EvidenceLedger, ToolContext

PIPELINES = ["single_prompt", "single_agent", "multi_agent_no_critic", "multi_agent"]
PIPELINE_LABELS = {
    "single_prompt": "Single prompt (no tools)",
    "single_agent": "Single ReAct agent (all tools)",
    "multi_agent_no_critic": "Multi-agent, no critic",
    "multi_agent": "Multi-agent + critic (SentinelAI)",
}
SPECIALISTS = {
    "log_analyst": (prompts.LOG_ANALYST, LOG_TOOLS),
    "context": (prompts.CONTEXT, CONTEXT_TOOLS),
    "threat_intel": (prompts.THREAT_INTEL, INTEL_TOOLS),
}


class InvState(TypedDict, total=False):
    investigation_id: str
    pipeline: str
    interactive: bool
    alert: Dict[str, Any]
    models: Dict[str, str]
    plan: Dict[str, Any]
    task_queue: List[Dict[str, Any]]
    current_task: Optional[Dict[str, Any]]
    completed: List[Dict[str, Any]]
    dispatches: int
    critic_reviews: List[Dict[str, Any]]
    needs_rereview: bool
    route_log: List[Dict[str, Any]]
    next: str
    raw_report: Dict[str, Any]
    report: Dict[str, Any]
    decision: Dict[str, Any]
    status: str


# ---------------------------------------------------------------------------
# Per-run (non-serialisable) resources
# ---------------------------------------------------------------------------

@dataclass
class Run:
    ctx: ToolContext
    meter: UsageMeter
    emit: Callable[[str, Dict[str, Any]], None]
    extra: Dict[str, Any] = field(default_factory=dict)


RUNS: Dict[str, Run] = {}
_runs_lock = threading.Lock()


def register_run(inv_id: str, run: Run) -> None:
    with _runs_lock:
        RUNS[inv_id] = run


def get_run(state: InvState) -> Run:
    inv = state["investigation_id"]
    with _runs_lock:
        if inv not in RUNS:  # e.g. resumed after a restart: tools are no longer needed
            RUNS[inv] = Run(ctx=ToolContext(alert=state.get("alert", {}), ledger=EvidenceLedger()), meter=UsageMeter(),
                            emit=lambda k, d: None)
        return RUNS[inv]


def drop_run(inv_id: str) -> None:
    with _runs_lock:
        RUNS.pop(inv_id, None)


# ---------------------------------------------------------------------------
# Briefs passed to agents
# ---------------------------------------------------------------------------

def _j(obj: Any, limit: int = 6000) -> str:
    return json.dumps(obj, default=str, ensure_ascii=False, separators=(",", ":"))[:limit]


def alert_brief(alert: Dict[str, Any]) -> str:
    view = {k: alert.get(k) for k in ("alert_id", "title", "severity", "first_seen", "last_seen", "entities")}
    view["default_tool_window"] = alert.get("default_window")
    view["detections"] = alert.get("detections", [])
    view["triggering_events"] = alert.get("triggering_events", [])
    return "SIEM ALERT:\n" + _j(view, 6500)


def cited_ids(completed: List[Dict[str, Any]]) -> List[str]:
    out: List[str] = []
    for c in completed:
        f = c.get("findings") or {}
        for o in f.get("observations", []):
            for i in o.get("evidence_ids", []):
                if i not in out:
                    out.append(i)
    return out


def ledger_digest(run: "Run", first: List[str], limit: int = 45) -> List[Dict[str, str]]:
    """Ledger entries for the critic/synthesiser: cited items first, then the rest, truncated."""
    order = {eid: i for i, eid in enumerate(first)}
    items = sorted(run.ctx.ledger.items(), key=lambda it: (0 if it.id in order else 1, order.get(it.id, 0)))
    return [{"id": i.id, "kind": i.kind, "summary": i.summary[:150]} for i in items[:limit]]


def findings_digest(completed: List[Dict[str, Any]], detail: bool = True) -> List[Dict[str, Any]]:
    out = []
    for c in completed:
        f = c["findings"]
        item = {"agent": c["agent"], "objective": c["objective"], "summary": f.get("summary", "")}
        if detail:
            item["observations"] = [{"claim": o["claim"], "evidence_ids": o.get("evidence_ids", []),
                                     "supports": o.get("supports")} for o in f.get("observations", [])][:8]
            if f.get("mitre_techniques"):
                item["mitre_techniques"] = [{"id": t["id"], "reason": t.get("reason", "")} for t in f["mitre_techniques"]]
            if f.get("open_questions"):
                item["open_questions"] = f["open_questions"][:4]
        out.append(item)
    return out


def _model(state: InvState, role: str) -> str:
    return (state.get("models") or {}).get(role) or settings.model_for(role)


# ---------------------------------------------------------------------------
# Nodes
# ---------------------------------------------------------------------------

def node_plan(state: InvState) -> Dict[str, Any]:
    run = get_run(state)
    run.emit("agent_start", {"agent": "orchestrator", "phase": "plan"})
    with agent_scope("orchestrator"):
        plan = structured(_model(state, "orchestrator"), prompts.PLANNER, alert_brief(state["alert"]), Plan)
    data = plan.model_dump()
    run.emit("plan", data)
    run.emit("agent_finish", {"agent": "orchestrator", "phase": "plan", "summary": plan.alert_assessment})
    return {"plan": data, "task_queue": [{**t, "source": "plan"} for t in data["tasks"]], "dispatches": 0,
            "completed": [], "critic_reviews": [], "route_log": []}


def node_supervisor(state: InvState) -> Dict[str, Any]:
    run = get_run(state)
    queue = list(state.get("task_queue") or [])
    completed = state.get("completed") or []
    dispatches = int(state.get("dispatches") or 0)
    critic_on = state["pipeline"] == "multi_agent"
    have_review = bool(state.get("critic_reviews"))
    route_log = list(state.get("route_log") or [])

    forced = [t for t in queue if t.get("source") == "critic"]
    if forced:
        t = forced[0]
        queue.remove(t)
        route_log.append({"next": t["agent"], "reason": "Critic follow-up", "objective": t["objective"]})
        run.emit("route", route_log[-1])
        return {"current_task": t, "task_queue": queue, "next": t["agent"], "route_log": route_log}
    if state.get("needs_rereview"):
        nxt = "critic" if settings.critic_rereview else "synthesize"
        reason = "Follow-ups complete; returning to the critic." if nxt == "critic" else "Critic follow-ups complete."
        route_log.append({"next": nxt, "reason": reason})
        run.emit("route", route_log[-1])
        return {"next": nxt, "needs_rereview": False, "route_log": route_log}

    def finish(reason: str) -> Dict[str, Any]:
        nxt = "critic" if critic_on and not have_review else "synthesize"
        route_log.append({"next": nxt, "reason": reason})
        run.emit("route", route_log[-1])
        return {"next": nxt, "task_queue": queue, "route_log": route_log}

    if dispatches >= settings.max_supervisor_dispatches:
        return finish(f"Dispatch budget ({settings.max_supervisor_dispatches}) reached.")
    if queue:
        # Planned work runs in order without an LLM call; the supervisor re-plans only once the plan is exhausted.
        t = queue.pop(0)
        route_log.append({"next": t["agent"], "reason": "Planned task" if completed else "First planned task",
                          "objective": t["objective"]})
        run.emit("route", route_log[-1])
        return {"current_task": t, "task_queue": queue, "next": t["agent"], "route_log": route_log}
    if sum(1 for r in route_log if r.get("source") == "supervisor-llm") >= 2:
        return finish("The supervisor has already extended the plan twice.")

    brief = {
        "alert": {k: state["alert"].get(k) for k in ("alert_id", "title", "entities", "first_seen")},
        "hypotheses": (state.get("plan") or {}).get("hypotheses", []),
        "planned_tasks_not_done": [{"agent": t["agent"], "objective": t["objective"]} for t in queue],
        "findings_so_far": findings_digest(completed),
        "dispatches_left": settings.max_supervisor_dispatches - dispatches,
    }
    with agent_scope("orchestrator"):
        decision = structured(_model(state, "orchestrator"), prompts.ROUTER, _j(brief, 9000), RouteDecision)
    if decision.next == "finish":
        route_log.append({"next": "finish", "reason": decision.reason, "source": "supervisor-llm"})
        return finish(decision.reason)
    objective = decision.objective.strip()
    for t in queue:
        if t["agent"] == decision.next:
            queue.remove(t)
            objective = objective or t["objective"]
            break
    task = {"agent": decision.next, "objective": objective or "Continue the investigation.", "source": "router"}
    route_log.append({"next": decision.next, "reason": decision.reason, "objective": task["objective"],
                      "source": "supervisor-llm"})
    run.emit("route", route_log[-1])
    return {"current_task": task, "task_queue": queue, "next": decision.next, "route_log": route_log}


def _specialist_node(role: str) -> Callable[[InvState], Dict[str, Any]]:
    system, tools = SPECIALISTS[role]

    def node(state: InvState) -> Dict[str, Any]:
        run = get_run(state)
        task = state["current_task"] or {"objective": "Investigate the alert.", "source": "router"}
        run.emit("agent_start", {"agent": role, "objective": task["objective"], "source": task.get("source")})
        others = findings_digest(state.get("completed") or [], detail=False)
        brief = (f"{alert_brief(state['alert'])}\n\nHYPOTHESES: {_j((state.get('plan') or {}).get('hypotheses', []), 1500)}"
                 f"\n\nFINDINGS FROM OTHER AGENTS: {_j(others, 2500)}"
                 f"\n\nYOUR OBJECTIVE: {task['objective']}")
        findings, stats = run_tool_agent(agent=role, spec=_model(state, role), system=system, task=brief, tools=tools,
                                         finish_schema=Findings, finish_name="submit_findings",
                                         max_steps=settings.max_specialist_steps, emit=run.emit)
        entry = {"agent": role, "objective": task["objective"], "source": task.get("source"),
                 "findings": findings.model_dump(), "stats": stats}
        run.emit("agent_finish", {"agent": role, "summary": findings.summary, "stats": stats,
                                  "observations": findings.model_dump()["observations"],
                                  "mitre_techniques": findings.model_dump()["mitre_techniques"]})
        queue = state.get("task_queue") or []
        upd: Dict[str, Any] = {"completed": (state.get("completed") or []) + [entry], "current_task": None}
        if task.get("source") == "critic":
            upd["needs_rereview"] = not any(t.get("source") == "critic" for t in queue)
        else:
            upd["dispatches"] = int(state.get("dispatches") or 0) + 1
        return upd

    node.__name__ = f"node_{role}"
    return node


def node_critic(state: InvState) -> Dict[str, Any]:
    run = get_run(state)
    reviews = list(state.get("critic_reviews") or [])
    round_no = len(reviews)
    run.emit("agent_start", {"agent": "critic", "round": round_no + 1})
    completed = state.get("completed") or []
    cited = [i for c in completed for o in c["findings"].get("observations", []) for i in o.get("evidence_ids", [])]
    audit = verify_citations(cited, run.ctx.ledger)
    can_follow_up = round_no < settings.max_critic_loops
    payload = {
        "alert": alert_brief(state["alert"]),
        "hypotheses": (state.get("plan") or {}).get("hypotheses", []),
        "findings": findings_digest(completed),
        "automated_citation_check": {"invalid_ids": audit["invalid"], "precision": audit["precision"]},
        "prompt_injection_flags": [{k: f.get(k) for k in ("record_id", "field", "excerpt")} for f in run.ctx.guard_flags][:6],
        "evidence_ledger": ledger_digest(run, cited, 40),
        "max_follow_ups": settings.max_critic_followups if can_follow_up else 0,
    }
    with agent_scope("critic"):
        review = structured(_model(state, "critic"), prompts.CRITIC, _j(payload, 14000), CriticReview)
    data = review.model_dump()
    data["citation_audit"] = audit
    data["round"] = round_no + 1
    data["follow_ups"] = data["follow_ups"][: settings.max_critic_followups] if can_follow_up else []
    reviews.append(data)
    run.emit("critic_review", data)
    run.emit("agent_finish", {"agent": "critic", "summary": review.assessment, "leaning": review.leaning})
    if data["follow_ups"]:
        queue = list(state.get("task_queue") or []) + [{**t, "source": "critic"} for t in data["follow_ups"]]
        return {"critic_reviews": reviews, "task_queue": queue, "next": "supervisor"}
    return {"critic_reviews": reviews, "next": "synthesize"}


def node_synthesize(state: InvState) -> Dict[str, Any]:
    run = get_run(state)
    run.emit("agent_start", {"agent": "orchestrator", "phase": "synthesis"})
    reviews = state.get("critic_reviews") or []
    payload = {
        "alert": alert_brief(state["alert"]),
        "hypotheses": (state.get("plan") or {}).get("hypotheses", []),
        "findings": findings_digest(state.get("completed") or []),
        "critic_review": ({k: reviews[-1].get(k) for k in ("assessment", "issues", "benign_explanation", "leaning")}
                          if reviews else None),
        "prompt_injection_flags": [{k: f.get(k) for k in ("record_id", "field", "excerpt")} for f in run.ctx.guard_flags][:6],
        "evidence_ledger": ledger_digest(run, cited_ids(state.get("completed") or []), 50),
    }
    with agent_scope("orchestrator"):
        report = structured(_model(state, "orchestrator"), prompts.SYNTHESIS, _j(payload, 16000), Report, max_tokens=3000)
    run.emit("agent_finish", {"agent": "orchestrator", "phase": "synthesis", "summary": report.executive_summary})
    return {"raw_report": report.model_dump()}


def node_single_agent(state: InvState) -> Dict[str, Any]:
    run = get_run(state)
    run.emit("agent_start", {"agent": "single_agent", "objective": "Investigate the alert end to end."})
    report, stats = run_tool_agent(agent="single_agent", spec=_model(state, "orchestrator"), system=prompts.SINGLE_AGENT,
                                   task=alert_brief(state["alert"]), tools=ALL_TOOLS, finish_schema=Report,
                                   finish_name="submit_report", max_steps=settings.max_specialist_steps * 2,
                                   emit=run.emit)
    run.emit("agent_finish", {"agent": "single_agent", "summary": report.executive_summary, "stats": stats})
    return {"raw_report": report.model_dump(), "completed": [{"agent": "single_agent", "objective": "end-to-end",
                                                             "source": "plan", "findings": {}, "stats": stats}]}


def node_single_prompt(state: InvState) -> Dict[str, Any]:
    run = get_run(state)
    run.emit("agent_start", {"agent": "single_prompt"})
    with agent_scope("single_prompt"):
        report = structured(_model(state, "orchestrator"), prompts.SINGLE_PROMPT, alert_brief(state["alert"]), Report)
    run.emit("agent_finish", {"agent": "single_prompt", "summary": report.executive_summary})
    return {"raw_report": report.model_dump()}


def node_finalize(state: InvState) -> Dict[str, Any]:
    run = get_run(state)
    reviews = state.get("critic_reviews") or []
    final = finalise_report(state["raw_report"], run.ctx.ledger, reviews[-1] if reviews else None, run.ctx.guard_flags)
    run.emit("report", final)
    return {"report": final}


def node_human_review(state: InvState) -> Dict[str, Any]:
    report = state["report"]
    if not report["hitl"]["required"]:
        return {"decision": {"decision": "not_required", "notes": "Policy did not require analyst approval."}}
    if not state.get("interactive"):
        return {"decision": {"decision": "not_requested", "notes": "Batch/evaluation run: approval not requested."}}
    get_run(state).emit("awaiting_approval", {"reasons": report["hitl"]["reasons"]})
    decision = interrupt({
        "type": "analyst_approval",
        "investigation_id": state["investigation_id"],
        "verdict": report["verdict"],
        "severity": report["severity"],
        "confidence": report["confidence"],
        "reasons": report["hitl"]["reasons"],
        "actions": report["recommended_actions"],
    })
    return {"decision": decision if isinstance(decision, dict) else {"decision": str(decision)}}


def node_respond(state: InvState) -> Dict[str, Any]:
    run = get_run(state)
    decision = state.get("decision") or {}
    kind = decision.get("decision", "not_required")
    report = json.loads(json.dumps(state["report"]))
    approved = set(decision.get("approved_actions") or [])
    for i, a in enumerate(report["recommended_actions"]):
        if not a.get("requires_approval"):
            a["status"] = "simulated_executed"
        elif kind == "approve" and (not approved or i in approved):
            a["status"] = "approved_simulated"
        elif kind in ("approve", "reject"):
            a["status"] = "rejected"
        else:
            a["status"] = "pending_approval"
    report["analyst_decision"] = decision
    if decision.get("verdict_override"):
        report["analyst_verdict"] = decision["verdict_override"]
    run.emit("response", {"decision": kind, "actions": [{"action": a["action"], "status": a["status"]}
                                                        for a in report["recommended_actions"]]})
    return {"report": report, "status": "completed"}


# ---------------------------------------------------------------------------
# Graph construction
# ---------------------------------------------------------------------------

def _tail(g: StateGraph, first: str) -> None:
    g.add_node("finalize", node_finalize)
    g.add_node("human_review", node_human_review)
    g.add_node("respond", node_respond)
    g.add_edge(first, "finalize")
    g.add_edge("finalize", "human_review")
    g.add_edge("human_review", "respond")
    g.add_edge("respond", END)


def build_graph(pipeline: str, checkpointer: Any = None):
    if pipeline not in PIPELINES:
        raise ValueError(f"Unknown pipeline {pipeline}")
    g = StateGraph(InvState)
    if pipeline == "single_prompt":
        g.add_node("single_prompt", node_single_prompt)
        g.add_edge(START, "single_prompt")
        _tail(g, "single_prompt")
    elif pipeline == "single_agent":
        g.add_node("single_agent", node_single_agent)
        g.add_edge(START, "single_agent")
        _tail(g, "single_agent")
    else:
        g.add_node("plan", node_plan)
        g.add_node("supervisor", node_supervisor)
        for role in SPECIALISTS:
            g.add_node(role, _specialist_node(role))
            g.add_edge(role, "supervisor")
        g.add_node("synthesize", node_synthesize)
        g.add_edge(START, "plan")
        g.add_edge("plan", "supervisor")
        targets = {r: r for r in SPECIALISTS}
        targets["synthesize"] = "synthesize"
        if pipeline == "multi_agent":
            g.add_node("critic", node_critic)
            targets["critic"] = "critic"
            g.add_conditional_edges("critic", lambda s: s["next"], {"supervisor": "supervisor", "synthesize": "synthesize"})
        g.add_conditional_edges("supervisor", lambda s: s["next"], targets)
        _tail(g, "synthesize")
    return g.compile(checkpointer=checkpointer)


_checkpointer = None
_cp_lock = threading.Lock()


def get_checkpointer():
    global _checkpointer
    with _cp_lock:
        if _checkpointer is None:
            from langgraph.checkpoint.sqlite import SqliteSaver

            conn = sqlite3.connect(settings.resolved_checkpoint_db, check_same_thread=False)
            _checkpointer = SqliteSaver(conn)
        return _checkpointer


_graphs: Dict[tuple, Any] = {}


def get_graph(pipeline: str, interactive: bool):
    key = (pipeline, interactive)
    if key not in _graphs:
        _graphs[key] = build_graph(pipeline, get_checkpointer() if interactive else None)
    return _graphs[key]


def graph_mermaid(pipeline: str = "multi_agent") -> str:
    return build_graph(pipeline).get_graph().draw_mermaid()
