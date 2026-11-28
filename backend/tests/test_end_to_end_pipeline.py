"""End-to-end pipeline tests that need no API key.

The real LangGraph workflow, tools, ChromaDB RAG, scoring, HITL policy, persistence, report export
and evaluation harness all run for real. Only the LLM call (`invoke_json_llm`) is replaced by a
small scripted stand-in, so these tests check that the system is wired correctly, not how accurate
any particular model is. Accuracy numbers come from `scripts/run_evaluation.py` with a real LLM.

Everything runs against a throwaway SQLite database so the shipped database is untouched.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.agents import baselines, graph  # noqa: E402
from app.agents.prompts import CRITIC_AGENT_PROMPT  # noqa: E402
from app.database import Base  # noqa: E402

EVIDENCE_ID_RE = re.compile(r"\b(?:AUTH|NET|END|USR|AST|HIST|IOC)-[A-Z0-9-]+\b|\bT\d{4}(?:\.\d{3})?\b|\bCVE-\d{4}-\d+\b")
FAKE_HALLUCINATED_ID = "AUTH-999999"


class ScriptedLLM:
    """Deterministic stand-in for the LLM.

    It cites only IDs that appear in the prompt it receives (plus one fabricated ID when asked to,
    to exercise the hallucination guardrail) and picks a verdict from simple keyword rules.
    """

    def __init__(self, hallucinate: bool = False, critic_requests_followup: bool = True):
        self.hallucinate = hallucinate
        self.critic_requests_followup = critic_requests_followup
        self.calls = 0
        self.critic_calls = 0

    def __call__(self, system_prompt: str, user_prompt: str, temperature=None):
        self.calls += 1
        ids = sorted(set(EVIDENCE_ID_RE.findall(user_prompt)))[:12]
        if self.hallucinate:
            ids.append(FAKE_HALLUCINATED_ID)
        low = user_prompt.lower()
        if any(k in low for k in ("chg-", "trv-", "benign_allowlisted", "approved change")):
            verdict, severity = "false_positive", "low"
        elif "malicious" in low:
            verdict, severity = "confirmed_incident", "high"
        else:
            verdict, severity = "suspicious", "medium"

        out = {
            "investigation_plan": ["Correlate logs", "Check context", "Check threat intel"],
            "delegated_tasks": {
                "log_analyst": "Correlate logs around alert entities.",
                "context_agent": "Check user/asset context.",
                "threat_intel": "Check IOCs and RAG.",
            },
            "initial_hypotheses": ["malicious", "benign"],
            "summary": "Scripted test finding.",
            "key_findings": ["Scripted finding grounded in retrieved IDs."],
            "cited_evidence_ids": ids,
            "verdict": verdict,
            "severity": severity,
            "llm_confidence": 0.85,
            "executive_summary": "Scripted executive summary describing the observed evidence for this alert.",
            "recommended_actions": [
                {"action": "Review the correlated events", "priority": "medium", "rationale": "Test"}
            ],
        }
        if system_prompt == CRITIC_AGENT_PROMPT:
            self.critic_calls += 1
            first = self.critic_calls == 1
            out.update(
                {
                    "critique_summary": "Scripted critic review.",
                    "evidence_verification_status": "verified",
                    "critic_confidence": 0.8,
                    "benign_explanation_assessment": "Checked approved changes and travel notices.",
                    "needs_reinvestigation": bool(self.critic_requests_followup and first),
                    "reinvestigation_requests": (
                        [{"target_agent": "log_analyst", "query": "Widen the log window"}]
                        if self.critic_requests_followup and first
                        else []
                    ),
                }
            )
        return out


@pytest.fixture()
def temp_db(monkeypatch, tmp_path):
    """Point every module that opens DB sessions at a throwaway SQLite file."""
    from app import database
    from app.data.seed_data import seed_alerts_in_db
    from app.services import evaluation_service, investigation_service

    engine = create_engine(f"sqlite:///{(tmp_path / 'test.db').as_posix()}", connect_args={"check_same_thread": False})
    TestSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    from app import models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    for mod in (database, investigation_service, evaluation_service):
        monkeypatch.setattr(mod, "SessionLocal", TestSession)
    db = TestSession()
    seed_alerts_in_db(db, force_reset=False)
    db.close()
    return TestSession


def _install_llm(monkeypatch, fake: ScriptedLLM):
    monkeypatch.setattr(graph, "invoke_json_llm", fake)
    monkeypatch.setattr(baselines, "invoke_json_llm", fake)


def _start(TestSession, alert_id: str, mode: str):
    from app.models import Investigation
    from app.services.investigation_service import execute_investigation_sync

    db = TestSession()
    inv_id = f"TEST-{mode}-{alert_id}"
    db.add(Investigation(id=inv_id, alert_id=alert_id, architecture_mode=mode, llm_provider="test",
                         llm_model="scripted", status="running", approval_status="not_required"))
    db.commit()
    db.close()
    return execute_investigation_sync(inv_id, alert_id, architecture_mode=mode, emit_events=False)


def test_full_multi_agent_run_uses_all_five_agents_and_critic_loop(temp_db, monkeypatch):
    fake = ScriptedLLM()
    _install_llm(monkeypatch, fake)
    inv = _start(temp_db, "ALT-001", "multi_agent")

    assert inv.status in ("completed", "awaiting_approval")
    db = temp_db()
    from app.models import AgentTrace

    agents = {t.agent_name for t in db.query(AgentTrace).filter_by(investigation_id=inv.id)}
    db.close()
    assert {"Orchestrator Agent", "Log Analyst Agent", "Context Agent",
            "Threat Intelligence Agent", "Critic Agent"} <= agents
    assert inv.critic_loops_used == 1, "Critic's follow-up request should trigger one re-investigation round"
    assert inv.timeline, "Log Analyst should build a timeline"
    assert inv.tool_calls_count >= 5
    assert 0.0 <= inv.confidence_score <= 1.0
    assert inv.verdict in ("false_positive", "suspicious", "confirmed_incident")
    assert inv.severity in ("low", "medium", "high", "critical")
    assert inv.verification_audit.get("hallucinated_count", 0) == 0


def test_hallucinated_citation_is_caught_and_forces_human_review(temp_db, monkeypatch):
    _install_llm(monkeypatch, ScriptedLLM(hallucinate=True, critic_requests_followup=False))
    inv = _start(temp_db, "ALT-001", "multi_agent")
    assert FAKE_HALLUCINATED_ID in inv.verification_audit.get("hallucinated_citations", [])
    assert inv.requires_human_approval is True
    assert any("unsupported citation" in r.lower() for r in (inv.approval_reasons or []))


def test_critic_ablation_and_baselines_run(temp_db, monkeypatch):
    _install_llm(monkeypatch, ScriptedLLM())
    no_critic = _start(temp_db, "ALT-001", "multi_agent_no_critic")
    assert no_critic.critic_loops_used == 0
    single_agent = _start(temp_db, "ALT-001", "single_agent")
    assert single_agent.tool_calls_count > 0
    single_prompt = _start(temp_db, "ALT-001", "single_prompt")
    assert single_prompt.tool_calls_count == 0


def test_markdown_incident_report_contains_required_sections(temp_db, monkeypatch):
    from app.models import Alert
    from app.services.investigation_service import render_markdown_report

    _install_llm(monkeypatch, ScriptedLLM())
    inv = _start(temp_db, "ALT-001", "multi_agent")
    db = temp_db()
    md = render_markdown_report(inv, db.get(Alert, "ALT-001"))
    db.close()
    for section in ("Triage Verdict", "Executive Summary", "Event Timeline", "MITRE ATT&CK",
                    "Critic Agent Verification", "Recommended Response Actions"):
        assert section in md


def test_evaluation_harness_all_configs_all_15_scenarios(temp_db, monkeypatch):
    from app.models import EvaluationRun
    from app.services.evaluation_report import render_evaluation_report_markdown
    from app.services.evaluation_service import create_evaluation_run, run_evaluation_cases

    _install_llm(monkeypatch, ScriptedLLM())
    configs = ["single_prompt", "single_agent", "multi_agent_no_critic", "multi_agent"]
    db = temp_db()
    run, alert_ids = create_evaluation_run(db, "pytest benchmark", configs)
    db.close()
    assert len(alert_ids) == 15

    metrics = run_evaluation_cases(run.id, alert_ids, configs, max_attempts=1, case_delay_sec=0)
    assert metrics["failed_cases"] == []
    for cfg in configs:
        m = metrics["by_configuration"][cfg]
        assert m["cases_evaluated"] == 15
        assert set(m["category_accuracy_pct"]) == {
            "brute_force", "suspicious_login", "phishing", "suspicious_powershell", "benign_lookalike"
        }

    db = temp_db()
    stored = db.get(EvaluationRun, run.id)
    assert stored.status == "completed"
    assert len(stored.case_results) == 60
    md = render_evaluation_report_markdown(stored)
    db.close()
    assert "Headline Metrics" in md and "Per-Case Results" in md and "Critic ablation" in md


def test_evaluation_survives_failing_cases(temp_db, monkeypatch):
    """A rate-limited case is retried, then recorded as failed without aborting the run."""
    from app.services.evaluation_service import create_evaluation_run, run_evaluation_cases

    good = ScriptedLLM()

    def flaky(system_prompt, user_prompt, temperature=None):
        if "SCN-BF-01" in user_prompt or "ALT-001" in user_prompt:
            raise RuntimeError("Error code: 429 - rate limit (simulated)")
        return good(system_prompt, user_prompt, temperature)

    monkeypatch.setattr(baselines, "invoke_json_llm", flaky)
    db = temp_db()
    run, alert_ids = create_evaluation_run(db, "flaky", ["single_prompt"], ["SCN-BF-01", "SCN-BN-01"])
    db.close()
    metrics = run_evaluation_cases(run.id, alert_ids, ["single_prompt"], max_attempts=2, case_delay_sec=0)
    assert len(metrics["failed_cases"]) == 1
    assert metrics["by_configuration"]["single_prompt"]["cases_evaluated"] == 1


def _gate_state(rec, status="verified", unsupported=None, authorized=False, ioc="none"):
    return {
        "retrieved_evidence_ids": ["AUTH-1001", "USR-101"],
        "context_findings": {"has_approved_authorization": authorized},
        "threat_intel_findings": {"ioc_assessment": ioc},
        "critic_review": {
            "recommended_verdict_adjustment": rec,
            "recommended_severity_adjustment": "medium",
            "evidence_verification_status": status,
            "unsupported_claims": unsupported or [],
            "adjustment_evidence_ids": ["AUTH-1001", "FAKE-1"],
        },
    }


def test_critic_gate_blocks_unsupported_downgrades_and_allows_backed_ones():
    from app.agents.graph import gate_critic_adjustment

    # Verified evidence, no major gaps: a downgrade to suspicious is rejected and stripped
    r = gate_critic_adjustment(_gate_state("suspicious"))
    assert r["adjustment_gate"]["accepted"] is False
    assert "recommended_verdict_adjustment" not in r
    # Major gaps justify the downgrade
    assert gate_critic_adjustment(_gate_state("suspicious", status="major_gaps"))["adjustment_gate"]["accepted"]
    # Unsupported claims also justify it
    assert gate_critic_adjustment(_gate_state("suspicious", unsupported=["claim X"]))["adjustment_gate"]["accepted"]
    # False positive needs an authorization record
    assert not gate_critic_adjustment(_gate_state("false_positive"))["adjustment_gate"]["accepted"]
    assert gate_critic_adjustment(_gate_state("false_positive", authorized=True))["adjustment_gate"]["accepted"]
    assert gate_critic_adjustment(_gate_state("false_positive", ioc="benign_allowlisted"))["adjustment_gate"]["accepted"]
    # Escalations are always passed on; only verified support IDs are kept
    esc = gate_critic_adjustment(_gate_state("confirmed_incident"))
    assert esc["adjustment_gate"]["accepted"] and esc["recommended_verdict_adjustment"] == "confirmed_incident"
    assert esc["adjustment_gate"]["verified_support_ids"] == ["AUTH-1001"]


def test_gate_decision_is_stored_on_the_investigation(temp_db, monkeypatch):
    _install_llm(monkeypatch, ScriptedLLM(critic_requests_followup=False))
    inv = _start(temp_db, "ALT-001", "multi_agent")
    assert "adjustment_gate" in (inv.critic_review or {})
