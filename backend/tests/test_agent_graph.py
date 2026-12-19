"""The real LangGraph workflow, tools, ledger, verification and HITL, with the LLM replaced by a script.

These tests check that the agent system is wired correctly (routing, critic loop, budgets, interrupt/resume,
persistence), not how accurate any model is; accuracy comes from the evaluation harness with real models.
"""

from __future__ import annotations

import json
import time

import pytest
from sqlalchemy import select

from app.agents import graph
from app.agents.schemas import CriticReview, Findings, Plan, Report, RouteDecision
from app.config import settings
from app.models import Alert, Investigation, InvestigationEvent
from app.tools.registry import TOOLS_BY_NAME

CALLS: list = []


def fake_structured(spec, system, user, schema, temperature=None, max_tokens=2500):
    CALLS.append(schema.__name__)
    if schema is Plan:
        return Plan(alert_assessment="Brute force against one VPN account.",
                    hypotheses=[{"id": "H1", "statement": "Credential attack succeeded", "kind": "malicious"},
                                {"id": "H2", "statement": "User forgot password", "kind": "benign"}],
                    tasks=[{"agent": "log_analyst", "objective": "Count failures and check for a success."},
                           {"agent": "context", "objective": "Profile the user and look for tickets."}])
    if schema is RouteDecision:
        return RouteDecision(next="finish", reason="Hypotheses decided.")
    if schema is CriticReview:
        return CriticReview(assessment="Mostly sound.", leaning="confirmed_incident",
                            issues=[{"kind": "missing_evidence", "detail": "IP reputation unchecked", "importance": "medium"}],
                            follow_ups=[{"agent": "threat_intel", "objective": "Check 198.51.100.23 reputation."},
                                        {"agent": "context", "objective": "Check travel."}])
    if schema is Report:
        return Report(verdict="confirmed_incident", severity="high", confidence=0.9,
                      executive_summary="Brute force succeeded.", verdict_rationale="Failures then success.",
                      key_findings=[{"finding": "User profile", "evidence_ids": ["USR-101"]},
                                    {"finding": "Known bad IP", "evidence_ids": ["IOC-001", "MADE-UP-1"]}],
                      mitre_techniques=[{"id": "T1110", "reason": "brute force"}],
                      recommended_actions=[{"action": "Disable sarah.chen", "impact": "high"},
                                           {"action": "Notify user", "impact": "low"}])
    raise AssertionError(schema)


def fake_tool_agent(*, agent, spec, system, task, tools, finish_schema, finish_name, max_steps, emit, temperature=None):
    CALLS.append(f"agent:{agent}")
    names = {t.name for t in tools}
    if agent == "log_analyst":
        TOOLS_BY_NAME["search_logs"].invoke({"query": "user:sarah.chen"})
    elif agent == "context":
        TOOLS_BY_NAME["get_user_profile"].invoke({"username": "sarah.chen"})
    elif agent == "threat_intel":
        assert "lookup_indicators" in names
        TOOLS_BY_NAME["lookup_indicators"].invoke({"indicators": ["198.51.100.23"]})
        TOOLS_BY_NAME["search_attack_techniques"].invoke({"query": "brute force"})
    if finish_schema is Report:
        report = fake_structured(spec, system, task, Report)
        CALLS.pop()  # the single agent submits its report through the finish tool, not a separate LLM call
        return report, {"steps": 1, "tool_calls": 1}
    return Findings(summary=f"{agent} done", observations=[{"claim": "x", "evidence_ids": ["USR-101"]}]), \
        {"steps": 1, "tool_calls": 1}


@pytest.fixture(autouse=True)
def scripted_llm(monkeypatch):
    CALLS.clear()
    monkeypatch.setattr(graph, "structured", fake_structured)
    monkeypatch.setattr(graph, "run_tool_agent", fake_tool_agent)
    monkeypatch.setattr(settings, "max_critic_followups", 1)
    monkeypatch.setattr(settings, "critic_rereview", False)
    yield


def _alert(db):
    return db.scalars(select(Alert).where(Alert.scenario_id == "SCN-BF-S0")).one()


def test_multi_agent_runs_plan_specialists_critic_and_synthesis(db):
    from app.services.investigations import create_investigation, execute

    inv = create_investigation(db, _alert(db), "multi_agent", interactive=False)
    execute(inv.id)
    db.expire_all()
    inv = db.get(Investigation, inv.id)
    assert inv.status == "completed", inv.error
    # plan -> 2 planned tasks -> router (finish) -> critic -> 1 follow-up (capped) -> synthesis
    assert CALLS == ["Plan", "agent:log_analyst", "agent:context", "RouteDecision", "CriticReview",
                     "agent:threat_intel", "Report"]
    assert [f["agent"] for f in inv.findings] == ["log_analyst", "context", "threat_intel"]
    r = inv.report
    assert r["verdict"] == "confirmed_incident"
    assert r["citations"]["invalid"] == ["MADE-UP-1"]  # caught by the deterministic verifier
    assert [t["id"] for t in r["mitre_techniques"]] == ["T1110"]
    assert r["hitl"]["required"]
    kinds = {e.kind for e in db.scalars(select(InvestigationEvent).where(InvestigationEvent.investigation_id == inv.id))}
    assert {"plan", "route", "tool_start", "tool_end", "critic_review", "report"} <= kinds


def test_no_critic_pipeline_skips_review(db):
    from app.services.investigations import create_investigation, execute

    inv = create_investigation(db, _alert(db), "multi_agent_no_critic", interactive=False)
    execute(inv.id)
    assert "CriticReview" not in CALLS and CALLS[-1] == "Report"


@pytest.mark.parametrize("pipeline,expected", [("single_agent", ["agent:single_agent"]), ("single_prompt", ["Report"])])
def test_baselines(db, pipeline, expected):
    from app.services.investigations import create_investigation, execute

    inv = create_investigation(db, _alert(db), pipeline, interactive=False)
    execute(inv.id)
    db.expire_all()
    assert db.get(Investigation, inv.id).status == "completed"
    assert CALLS == expected


def test_hitl_interrupt_and_resume(db):
    from app.services.investigations import create_investigation, execute, submit_decision

    inv = create_investigation(db, _alert(db), "multi_agent", interactive=True)
    execute(inv.id)
    db.expire_all()
    assert db.get(Investigation, inv.id).status == "awaiting_approval"

    submit_decision(inv.id, {"decision": "approve", "approved_actions": [0], "notes": "ok", "analyst": "test"})
    for _ in range(100):
        db.expire_all()
        if db.get(Investigation, inv.id).status == "completed":
            break
        time.sleep(0.1)
    final = db.get(Investigation, inv.id)
    assert final.status == "completed", final.error
    statuses = [a["status"] for a in final.report["recommended_actions"]]
    assert statuses == ["approved_simulated", "simulated_executed"]
    assert final.report["analyst_decision"]["decision"] == "approve"


def test_graph_topology_exposes_supervisor_and_critic_loop():
    g = graph.build_graph("multi_agent").get_graph()
    edges = {(e.source, e.target) for e in g.edges}
    assert ("supervisor", "critic") in edges and ("critic", "supervisor") in edges
    assert all((r, "supervisor") in edges for r in graph.SPECIALISTS)
    assert json.dumps(sorted(g.nodes))
