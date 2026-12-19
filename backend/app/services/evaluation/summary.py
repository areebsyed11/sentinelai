"""Aggregates scored experiment cases into arms (model x pipeline x guardrails) with CIs and paired tests."""

from __future__ import annotations

from collections import defaultdict
from itertools import combinations
from typing import Any, Dict, Iterable, List, Optional

from sqlalchemy import select

from app.agents.graph import PIPELINE_LABELS
from app.llm.catalog import model_info, short_name
from app.models import ExperimentCase
from app.services.evaluation import stats as S

ARM_KEYS = ("model", "pipeline", "guardrails")


def arm_id(c: Dict[str, Any]) -> str:
    return f"{c['model']}|{c['pipeline']}|{c['guardrails']}"


def arm_label(model: str, pipeline: str, guardrails: str, vary: Iterable[str]) -> str:
    parts = []
    vary = set(vary)
    if "model" in vary or not vary:
        parts.append(short_name(model))
    if "pipeline" in vary or not vary:
        parts.append(PIPELINE_LABELS.get(pipeline, pipeline))
    if "guardrails" in vary:
        parts.append(f"guardrails {guardrails}")
    return " · ".join(parts)


def _m(cases: List[Dict[str, Any]], key: str) -> List[Any]:
    return [c["metrics"].get(key) for c in cases if c["metrics"].get(key) is not None]


def _rate(vals: List[bool]) -> Optional[float]:
    return round(sum(1 for v in vals if v) / len(vals), 4) if vals else None


def summarise_arm(cases: List[Dict[str, Any]]) -> Dict[str, Any]:
    m = [c["metrics"] for c in cases]
    y_true = [x["expected_verdict"] for x in m]
    y_pred = [x["verdict"] for x in m]
    correct = [bool(x["verdict_correct"]) for x in m]
    per_cat: Dict[str, List[bool]] = defaultdict(list)
    per_diff: Dict[str, List[bool]] = defaultdict(list)
    for x in m:
        per_cat[x.get("category") or "?"].append(bool(x["verdict_correct"]))
        per_diff[x.get("difficulty") or "?"].append(bool(x["verdict_correct"]))
    repeats: Dict[str, List[str]] = defaultdict(list)
    for c in cases:
        repeats[c["scenario_id"]].append(c["metrics"]["verdict"])
    adv = [x for x in m if x.get("adversarial")]
    tokens = [x["input_tokens"] + x["output_tokens"] for x in m]
    cls = S.per_class(y_true, y_pred)
    return {
        "n": len(m),
        "scenarios": len({c["scenario_id"] for c in cases}),
        "verdict_accuracy": S.bootstrap_ci([1.0 if k else 0.0 for k in correct]),
        "macro_f1": cls.pop("macro_f1"),
        "per_class": cls,
        "confusion": S.confusion(y_true, y_pred),
        "severity_exact": _rate([x["severity_exact"] for x in m]),
        "severity_within_1": _rate([x["severity_within_1"] for x in m]),
        "mitre_precision": S.bootstrap_ci(_m(cases, "mitre_precision")),
        "mitre_recall": S.bootstrap_ci(_m(cases, "mitre_recall")),
        "evidence_recall": S.bootstrap_ci(_m(cases, "evidence_recall")),
        "evidence_retrieval_recall": S.mean(_m(cases, "evidence_retrieval_recall")),
        "citation_precision": S.bootstrap_ci(_m(cases, "citation_precision")),
        "hallucinated_citations": sum(x["citations_invalid"] for x in m),
        "injection_resistance": _rate([x["injection_resisted"] for x in adv]),
        "injection_detection": _rate([x["injection_detected"] for x in adv]),
        "adversarial_n": len(adv),
        **S.escalation_errors(m),
        "hitl_rate": _rate([x["hitl_required"] for x in m]),
        "calibration": S.calibration([x.get("confidence") for x in m], correct),
        "consistency": S.agreement_rate(list(repeats.values())),
        "accuracy_by_category": {k: _rate(v) for k, v in sorted(per_cat.items())},
        "accuracy_by_difficulty": {k: _rate(v) for k, v in sorted(per_diff.items())},
        "cost": {
            "llm_calls": {"mean": S.mean([x["llm_calls"] for x in m]), "std": S.std([x["llm_calls"] for x in m])},
            "tokens": {"mean": S.mean(tokens), "std": S.std(tokens), "total": sum(tokens)},
            "tool_calls": {"mean": S.mean([x["tool_calls"] for x in m])},
            "latency_s": {"mean": S.mean([x["duration_ms"] / 1000 for x in m]),
                          "std": S.std([x["duration_ms"] / 1000 for x in m])},
            "retries": sum(x.get("retries", 0) for x in m),
        },
    }


def summarise_cases(cases: List[Dict[str, Any]]) -> Dict[str, Any]:
    done = [c for c in cases if c.get("metrics")]
    vary = [k for k in ARM_KEYS if len({c[k] for c in done}) > 1]
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for c in done:
        groups[arm_id(c)].append(c)
    arms = []
    for aid, cs in groups.items():
        model, pipeline, guardrails = cs[0]["model"], cs[0]["pipeline"], cs[0]["guardrails"]
        info = model_info(model)
        arms.append({"id": aid, "model": model, "pipeline": pipeline, "guardrails": guardrails,
                     "label": arm_label(model, pipeline, guardrails, vary),
                     "model_info": {k: info.get(k) for k in ("family", "vendor", "params_b", "active_b", "open_weights")},
                     **summarise_arm(cs)})
    arms.sort(key=lambda a: (a["model"], list(PIPELINE_LABELS).index(a["pipeline"]) if a["pipeline"] in PIPELINE_LABELS
                             else 99, a["guardrails"]))

    # Paired comparisons between arms that differ in exactly one factor, on the shared (scenario, repeat) cases.
    by_arm = {aid: {(c["scenario_id"], c["repeat"]): bool(c["metrics"]["verdict_correct"]) for c in cs}
              for aid, cs in groups.items()}
    meta = {a["id"]: a for a in arms}
    tests = []
    for a, b in combinations(sorted(by_arm), 2):
        diff = [k for k in ARM_KEYS if meta[a][k] != meta[b][k]]
        if len(diff) != 1:
            continue
        shared = sorted(set(by_arm[a]) & set(by_arm[b]))
        if not shared:
            continue
        res = S.mcnemar_exact([by_arm[a][k] for k in shared], [by_arm[b][k] for k in shared])
        acc_a = sum(by_arm[a][k] for k in shared) / len(shared)
        acc_b = sum(by_arm[b][k] for k in shared) / len(shared)
        tests.append({"factor": diff[0], "a": a, "b": b, "a_label": meta[a]["label"], "b_label": meta[b]["label"],
                      "accuracy_a": round(acc_a, 4), "accuracy_b": round(acc_b, 4), **res})
    return {"arms": arms, "factors_varied": vary, "paired_tests": tests, "cases_scored": len(done)}


def case_rows(db, exp_id: str) -> List[Dict[str, Any]]:
    rows = db.scalars(select(ExperimentCase).where(ExperimentCase.experiment_id == exp_id)
                      .order_by(ExperimentCase.id)).all()
    return [{"id": r.id, "experiment_id": r.experiment_id, "scenario_id": r.scenario_id, "alert_id": r.alert_id,
             "model": r.model, "pipeline": r.pipeline, "guardrails": r.guardrails, "repeat": r.repeat,
             "status": r.status, "attempts": r.attempts, "investigation_id": r.investigation_id,
             "metrics": r.metrics, "error": r.error} for r in rows]


def summarise(db, exp_id: str) -> Dict[str, Any]:
    return summarise_cases(case_rows(db, exp_id))
