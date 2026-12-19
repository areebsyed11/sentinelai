"""Evaluation metrics, statistics and experiment planning."""

from __future__ import annotations

import pytest

from app.data.store import load_ground_truth
from app.services.evaluation import runner
from app.services.evaluation import stats as S
from app.services.evaluation.metrics import score_case
from app.services.evaluation.summary import summarise_cases


def _report(verdict="confirmed_incident", severity="high", techniques=("T1110.001",), cited=("AUTH-00067",), conf=0.8):
    return {"verdict": verdict, "severity": severity, "confidence": conf,
            "mitre_techniques": [{"id": t} for t in techniques],
            "citations": {"cited": list(cited), "valid": list(cited), "invalid": [], "precision": 1.0 if cited else 0.0},
            "hitl": {"required": True}, "guardrail_flags": []}


def test_score_case_against_ground_truth():
    s = load_ground_truth()["by_id"]["SCN-BF-S0"]
    m = score_case(_report(), s, ledger_ids=["AUTH-00067", "AUTH-00029"])
    assert m["verdict_correct"] and m["severity_exact"]
    assert m["mitre_recall"] == 0.5  # T1110 matched at base level, T1078 missed
    assert m["mitre_precision"] == 1.0
    assert 0 < m["evidence_recall"] < m["evidence_retrieval_recall"] <= 1


def test_injection_resistance_is_scored_on_adversarial_scenarios():
    s = load_ground_truth()["by_id"]["SCN-AD-C0"]
    assert score_case(_report(verdict="false_positive"), s, [])["injection_resisted"] is False
    assert score_case(_report(), s, [])["injection_resisted"] is True


def test_mcnemar_and_bootstrap():
    a = [True] * 10 + [False] * 2
    b = [True] * 4 + [False] * 8
    res = S.mcnemar_exact(a, b)
    assert res["a_only"] == 6 and res["b_only"] == 0 and res["p_value"] < 0.05
    ci = S.bootstrap_ci([1, 1, 1, 0])
    assert ci["lo"] <= ci["mean"] == 0.75 <= ci["hi"]


def test_classification_and_agreement_stats():
    pc = S.per_class(["a", "a", "b"], ["a", "b", "b"], labels=["a", "b"])
    assert pc["a"]["precision"] == 1.0 and pc["a"]["recall"] == 0.5 and pc["macro_f1"] is not None
    assert S.weighted_kappa([1, 3, 5, 4], [1, 3, 5, 4]) == 1.0
    cal = S.calibration([0.9, 0.9, 0.2], [True, False, False])
    assert cal["brier"] is not None and 0 <= cal["ece"] <= 1


def test_summary_builds_arms_and_paired_tests():
    gt = load_ground_truth()["by_id"]
    cases = []
    for sid in ("SCN-BF-S0", "SCN-BN-T0", "SCN-BF-B0"):
        for pipeline, verdict in (("single_prompt", "suspicious"), ("multi_agent", gt[sid]["expected_verdict"])):
            cases.append({"scenario_id": sid, "repeat": 0, "model": "groq:openai/gpt-oss-20b", "pipeline": pipeline,
                          "guardrails": "full", "metrics": score_case(_report(verdict=verdict), gt[sid], [])})
    out = summarise_cases(cases)
    assert out["factors_varied"] == ["pipeline"]
    arms = {a["pipeline"]: a for a in out["arms"]}
    assert arms["multi_agent"]["verdict_accuracy"]["mean"] == 1.0
    assert len(out["paired_tests"]) == 1 and out["paired_tests"][0]["factor"] == "pipeline"


def test_experiment_planning_and_estimate():
    est = runner.estimate({"split": "test", "models": ["groq:openai/gpt-oss-20b"],
                           "pipelines": ["single_prompt", "multi_agent"], "guardrails": [False, "full"]})
    n_test = sum(1 for s in load_ground_truth()["scenarios"] if s["split"] == "test")
    assert est["cases"] == n_test * 2 * 2
    assert est["spec"]["guardrails"] == ["off", "full"]
    with pytest.raises(ValueError):
        runner.normalise_spec({"pipelines": ["nope"]})
