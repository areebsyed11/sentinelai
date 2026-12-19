"""Deterministic post-processing of agent reports: grounding, confidence, HITL and action policy.

Nothing here calls an LLM. It turns a model's :class:`Report` into the final, auditable report:

* **Citation verification** - every cited ID must exist in the evidence ledger (i.e. a tool actually
  returned it); unknown IDs are flagged as hallucinated.
* **ATT&CK grounding** - technique IDs must exist in the knowledge base; invented IDs are dropped.
* **Hybrid confidence** - the model's own confidence blended with citation precision, evidence coverage
  and the critic's audit.
* **HITL policy** - decides whether an analyst must approve before any response action.
* **Action policy** - every action is simulated (read-only sandbox); disruptive ones need approval.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from app.config import settings
from app.rag.knowledge_base import get_kb
from app.tools.runtime import EvidenceLedger

ID_RE = re.compile(r"^[A-Z0-9]+-[A-Z0-9-]+$|^T\d{4}(\.\d{3})?$|^CVE-\d{4}-\d{4,7}$", re.I)


def normalise_ids(ids: List[str]) -> List[str]:
    out = []
    for i in ids or []:
        s = str(i).strip().strip("[]()'\"`.,;")
        if s and s not in out:
            out.append(s)
    return out


def verify_citations(cited: List[str], ledger: EvidenceLedger) -> Dict[str, Any]:
    cited = normalise_ids(cited)
    valid = [c for c in cited if ledger.has(c)]
    invalid = [c for c in cited if not ledger.has(c)]
    precision = (len(valid) / len(cited)) if cited else 0.0
    return {"cited": cited, "valid": valid, "invalid": invalid, "precision": round(precision, 3)}


def ground_techniques(techniques: List[Dict[str, Any]], ledger: EvidenceLedger) -> Tuple[List[Dict[str, Any]], List[str]]:
    kb = get_kb()
    kept, dropped = [], []
    seen = set()
    for t in techniques:
        tid = str(t.get("id", "")).strip().upper()
        if not tid or tid in seen:
            continue
        rec = kb.get(tid)
        if not rec or rec["type"] != "attack":
            dropped.append(tid)
            continue
        seen.add(tid)
        kept.append({"id": rec["id"], "name": rec["title"].split(" ", 1)[1] if " " in rec["title"] else rec["title"],
                     "tactic": rec["tactic"], "reason": t.get("reason", ""),
                     "evidence_ids": [e for e in normalise_ids(t.get("evidence_ids", [])) if ledger.has(e)],
                     "retrieved": ledger.has(rec["id"])})
    return kept, dropped


def hybrid_confidence(model_conf: float, citations: Dict[str, Any], critic: Optional[Dict[str, Any]]) -> Dict[str, float]:
    model_conf = max(0.0, min(1.0, float(model_conf or 0.0)))
    precision = citations["precision"]
    coverage = min(1.0, len(citations["valid"]) / 4.0)
    critic_score = 1.0
    if critic:
        high = sum(1 for i in critic.get("issues", []) if i.get("importance") == "high")
        med = sum(1 for i in critic.get("issues", []) if i.get("importance") == "medium")
        critic_score = max(0.3, 1.0 - 0.2 * high - 0.07 * med)
    value = 0.45 * model_conf + 0.35 * (precision * (0.5 + 0.5 * coverage)) + 0.20 * critic_score
    return {"value": round(max(0.0, min(1.0, value)), 3), "model": round(model_conf, 3), "citation_precision": precision,
            "evidence_coverage": round(coverage, 3), "critic": round(critic_score, 3)}


def hitl_policy(verdict: str, severity: str, confidence: float, citations: Dict[str, Any],
                guard_flags: List[Dict[str, Any]], actions: List[Dict[str, Any]]) -> Dict[str, Any]:
    reasons = []
    if severity in ("high", "critical"):
        reasons.append(f"Severity is {severity}: policy requires analyst sign-off.")
    if verdict == "suspicious":
        reasons.append("Verdict is suspicious: a human must decide the outcome.")
    if confidence < settings.hitl_confidence_threshold:
        reasons.append(f"Confidence {confidence:.0%} is below the {settings.hitl_confidence_threshold:.0%} threshold.")
    if citations["invalid"]:
        reasons.append(f"{len(citations['invalid'])} citation(s) could not be verified against retrieved evidence.")
    if guard_flags:
        reasons.append(f"{len(guard_flags)} prompt-injection attempt(s) detected in the data.")
    if any(a.get("impact") == "high" for a in actions):
        reasons.append("Report recommends disruptive (high-impact) actions.")
    return {"required": bool(reasons), "reasons": reasons}


def finalise_report(report: Dict[str, Any], ledger: EvidenceLedger, critic: Optional[Dict[str, Any]],
                    guard_flags: List[Dict[str, Any]]) -> Dict[str, Any]:
    verdict = report.get("verdict", "suspicious")
    severity = report.get("severity", "medium")
    if verdict == "false_positive":
        severity = "low"

    cited: List[str] = []
    findings = []
    for f in report.get("key_findings", []):
        ids = normalise_ids(f.get("evidence_ids", []))
        cited += ids
        findings.append({"finding": f.get("finding", ""), "evidence_ids": ids,
                         "verified_ids": [i for i in ids if ledger.has(i)]})
    for t in report.get("mitre_techniques", []):
        cited += normalise_ids(t.get("evidence_ids", []))
    citations = verify_citations(cited, ledger)

    techniques, dropped = ground_techniques(report.get("mitre_techniques", []), ledger)
    if verdict == "false_positive":
        techniques = []

    actions = []
    for a in report.get("recommended_actions", []):
        a = dict(a)
        a["requires_approval"] = a.get("impact") == "high"
        a["execution"] = "simulated"  # read-only sandbox: nothing is ever executed
        actions.append(a)
    if verdict == "false_positive":
        actions = [a for a in actions if a.get("impact") != "high"]

    conf = hybrid_confidence(report.get("confidence", 0.5), citations, critic)
    hitl = hitl_policy(verdict, severity, conf["value"], citations, guard_flags, actions)

    evidence = []
    for eid in citations["valid"]:
        item = ledger.get(eid)
        if item:
            evidence.append({"id": item.id, "kind": item.kind, "title": item.title, "summary": item.summary,
                             "timestamp": item.timestamp, "retrieved_by": item.agent, "tool": item.tool, "data": item.data})
    evidence.sort(key=lambda e: (e["timestamp"] is None, e["timestamp"] or "", e["id"]))

    return {
        "verdict": verdict,
        "severity": severity,
        "confidence": conf["value"],
        "confidence_breakdown": conf,
        "executive_summary": report.get("executive_summary", ""),
        "verdict_rationale": report.get("verdict_rationale", ""),
        "key_findings": findings,
        "attack_narrative": report.get("attack_narrative", "") if verdict != "false_positive" else "",
        "mitre_techniques": techniques,
        "dropped_techniques": dropped,
        "benign_explanations_considered": report.get("benign_explanations_considered", []),
        "recommended_actions": actions,
        "open_questions": report.get("open_questions", []),
        "citations": citations,
        "cited_evidence": evidence,
        "guardrail_flags": guard_flags,
        "hitl": hitl,
    }
