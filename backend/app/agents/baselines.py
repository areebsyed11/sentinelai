"""Evaluation baseline configurations for SentinelAI:
  1. Single-Prompt LLM Baseline (no tools, no RAG, raw alert text only)
  2. Single-Agent Baseline (one generalist agent with tools and RAG, no role specialization or Critic)
"""

from __future__ import annotations

import json
import time
from typing import Any, Callable, Dict, List, Optional

from app.agents.prompts import (
    SINGLE_AGENT_BASELINE_PROMPT,
    SINGLE_PROMPT_BASELINE_PROMPT,
)
from app.agents.scoring import (
    compute_evidence_quality,
    compute_hybrid_confidence,
    evaluate_hitl_requirement,
    normalize_severity,
    normalize_verdict,
    verify_citations,
)
from app.llm_provider import invoke_json_llm
from app.tools.context_tools import get_asset_context, get_user_context
from app.tools.log_tools import correlate_events_and_build_timeline
from app.tools.threat_intel_tools import (
    lookup_ioc_reputation,
    query_cve_rag,
    query_mitre_attack_rag,
)


def _emit(cb: Optional[Callable[[Dict[str, Any]], None]], investigation_id: str, event: str, payload: Dict[str, Any]):
    if cb:
        try:
            cb({"event": event, "investigation_id": investigation_id, **payload})
        except Exception:
            pass


def run_single_prompt_baseline(
    investigation_id: str,
    alert_dict: Dict[str, Any],
    event_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Baseline 1: Single LLM prompt without tools or RAG."""
    t0 = time.perf_counter()
    _emit(event_callback, investigation_id, "agent_active", {"agent_name": "Single-Prompt LLM", "phase": "baseline"})

    raw = invoke_json_llm(
        SINGLE_PROMPT_BASELINE_PROMPT,
        f"Security Alert:\n{json.dumps(alert_dict, separators=(',', ':'))}",
    )
    verdict = normalize_verdict(raw.get("verdict"))
    severity = normalize_severity(raw.get("severity"))
    if verdict == "false_positive":
        severity = "low"

    cited = list(raw.get("cited_evidence_ids", []) or [])
    # No tools were executed -> retrieved_evidence_ids is empty; any claimed IDs are unverified/hallucinated
    citation_audit = verify_citations(cited_ids=cited, retrieved_evidence_ids=[])
    confidence_score, confidence_breakdown = compute_hybrid_confidence(
        llm_confidence=float(raw.get("llm_confidence", 0.65)),
        retrieved_sources={"logs": 0, "context": 0, "threat_intel": 0},
        citation_audit=citation_audit,
        critic_review=None,
        architecture_mode="single_prompt",
    )
    summary = str(raw.get("executive_summary") or "Single-prompt LLM assessment completed without tool evidence.")
    actions = raw.get("recommended_actions") or []
    evidence_quality_score, quality_audit = compute_evidence_quality(
        citation_audit=citation_audit,
        timeline=[],
        observed_evidence=[],
        recommended_actions=actions,
        executive_summary=summary,
    )
    requires_hitl, hitl_reasons = evaluate_hitl_requirement(
        verdict=verdict,
        severity=severity,
        confidence_score=confidence_score,
        critic_review=None,
        citation_audit=citation_audit,
    )

    dur_ms = int((time.perf_counter() - t0) * 1000)
    trace = {
        "step_order": 1,
        "agent_name": "Single-Prompt LLM",
        "action_type": "synthesize",
        "summary": f"Single-prompt baseline (no tools/RAG): Verdict={verdict.upper()}, Severity={severity.upper()}.",
        "tool_name": None,
        "tool_input": None,
        "tool_output_preview": {"verdict": verdict, "severity": severity, "confidence_score": confidence_score},
        "evidence_ids": [],
        "duration_ms": dur_ms,
    }
    _emit(event_callback, investigation_id, "agent_step", trace)

    return {
        "investigation_id": investigation_id,
        "architecture_mode": "single_prompt",
        "investigation_plan": ["Single-prompt direct alert analysis (no tools, no RAG, no critic)."],
        "timeline": [],
        "observed_evidence": [],
        "retrieved_evidence_ids": [],
        "log_analyst_findings": {},
        "context_findings": {},
        "threat_intel_findings": {},
        "critic_review": {"skipped": True, "critique_summary": "Not available in Single-Prompt baseline."},
        "reinvestigation_round": 0,
        "verdict": verdict,
        "severity": severity,
        "confidence_score": confidence_score,
        "confidence_breakdown": confidence_breakdown,
        "evidence_quality_score": evidence_quality_score,
        "requires_human_approval": requires_hitl,
        "approval_reasons": hitl_reasons,
        "executive_summary": summary,
        "mitre_techniques": raw.get("mitre_techniques", []) or [],
        "cve_references": raw.get("cve_references", []) or [],
        "recommended_actions": actions,
        "verification_audit": {
            **citation_audit,
            **quality_audit,
            "retrieved_sources": {"logs": 0, "context": 0, "threat_intel": 0},
        },
        "traces": [trace],
        "tool_calls_count": 0,
    }


def run_single_agent_baseline(
    investigation_id: str,
    alert_dict: Dict[str, Any],
    event_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Baseline 2: Single generalist agent equipped with tools & RAG (no multi-agent specialization or Critic)."""
    _emit(event_callback, investigation_id, "agent_active", {"agent_name": "Single Agent (Tools + RAG)", "phase": "baseline"})

    traces: List[Dict[str, Any]] = []
    evidence: List[Dict[str, Any]] = []
    evidence_ids: List[str] = []
    tool_calls = 0

    def add_ev(items: List[Dict[str, Any]]) -> None:
        existing = {e["id"] for e in evidence}
        for it in items:
            if it["id"] not in existing:
                evidence.append(it)
                evidence_ids.append(it["id"])
                existing.add(it["id"])

    # Step 1: Log correlation
    t1 = time.perf_counter()
    corr = correlate_events_and_build_timeline(
        user=alert_dict.get("affected_user"),
        host=alert_dict.get("affected_host"),
        source_ip=alert_dict.get("source_ip"),
        destination_ip=alert_dict.get("destination_ip"),
        indicators=alert_dict.get("indicators", []),
        reference_timestamp=alert_dict.get("timestamp"),
        window_hours=0.5,
    )
    tool_calls += 1
    add_ev(
        [
            {
                "id": item["event_id"],
                "evidence_type": f"{item['source']}_log",
                "source_agent": "Single Agent",
                "timestamp": item["timestamp"],
                "title": f"[{item['source'].upper()}] {item.get('host') or 'unknown'}",
                "summary": item["summary"],
                "raw": item["raw"],
            }
            for item in corr["timeline"]
        ]
    )
    tr1 = {
        "step_order": 1,
        "agent_name": "Single Agent (Tools + RAG)",
        "action_type": "tool_call",
        "summary": f"Correlated {corr['correlated_count']} log event(s).",
        "tool_name": "correlate_events_and_build_timeline",
        "tool_input": {"user": alert_dict.get("affected_user"), "host": alert_dict.get("affected_host")},
        "tool_output_preview": {"correlated_count": corr["correlated_count"]},
        "evidence_ids": corr["evidence_ids"],
        "duration_ms": int((time.perf_counter() - t1) * 1000),
    }
    traces.append(tr1)
    _emit(event_callback, investigation_id, "agent_step", tr1)

    # Step 2: Basic context lookup (user + asset; no dedicated historical/policy specialist)
    t2 = time.perf_counter()
    u_ctx = get_user_context(alert_dict.get("affected_user"))
    a_ctx = get_asset_context(hostname=alert_dict.get("affected_host"), ip_address=alert_dict.get("source_ip"))
    tool_calls += 2
    if u_ctx["found"] and u_ctx["profile"]:
        p = u_ctx["profile"]
        add_ev(
            [
                {
                    "id": p["user_id"],
                    "evidence_type": "user_context",
                    "source_agent": "Single Agent",
                    "timestamp": alert_dict.get("timestamp"),
                    "title": f"User: {p['full_name']} ({p['role']})",
                    "summary": p["risk_notes"],
                    "raw": p,
                }
            ]
        )
    for a in a_ctx["assets"]:
        add_ev(
            [
                {
                    "id": a["asset_id"],
                    "evidence_type": "asset_context",
                    "source_agent": "Single Agent",
                    "timestamp": alert_dict.get("timestamp"),
                    "title": f"Asset: {a['hostname']} ({a['criticality']})",
                    "summary": a["notes"],
                    "raw": a,
                }
            ]
        )
    tr2 = {
        "step_order": 2,
        "agent_name": "Single Agent (Tools + RAG)",
        "action_type": "tool_call",
        "summary": f"Retrieved user/asset context ({len(u_ctx['evidence_ids']) + len(a_ctx['evidence_ids'])} record(s)).",
        "tool_name": "get_user_and_asset_context",
        "tool_input": {"user": alert_dict.get("affected_user"), "host": alert_dict.get("affected_host")},
        "tool_output_preview": {"user_found": u_ctx["found"], "assets_found": a_ctx["count"]},
        "evidence_ids": u_ctx["evidence_ids"] + a_ctx["evidence_ids"],
        "duration_ms": int((time.perf_counter() - t2) * 1000),
    }
    traces.append(tr2)
    _emit(event_callback, investigation_id, "agent_step", tr2)

    # Step 3: Threat Intel + RAG
    t3 = time.perf_counter()
    indicators = list(
        {
            *(alert_dict.get("indicators", []) or []),
            *(corr["observed_iocs"].get("ips", []) or []),
            *(corr["observed_iocs"].get("domains", []) or []),
        }
    )
    ioc_out = lookup_ioc_reputation(indicators)
    q_text = f"{alert_dict.get('title', '')} {alert_dict.get('description', '')}"
    mitre_out = query_mitre_attack_rag(q_text, top_k=4)
    cve_out = query_cve_rag(q_text, top_k=2)
    tool_calls += 3
    for m in ioc_out["matches"]:
        add_ev(
            [
                {
                    "id": m["ioc_id"],
                    "evidence_type": "ioc_reputation",
                    "source_agent": "Single Agent",
                    "timestamp": alert_dict.get("timestamp"),
                    "title": f"IOC {m['indicator']} ({m['reputation']})",
                    "summary": m["category"],
                    "raw": m,
                }
            ]
        )
    for r in mitre_out["results"] + cve_out["results"]:
        add_ev(
            [
                {
                    "id": r["doc_id"],
                    "evidence_type": f"{r['source_type']}_rag",
                    "source_agent": "Single Agent",
                    "timestamp": alert_dict.get("timestamp"),
                    "title": r["title"],
                    "summary": r["snippet"][:200],
                    "raw": r["details"],
                }
            ]
        )
    tr3 = {
        "step_order": 3,
        "agent_name": "Single Agent (Tools + RAG)",
        "action_type": "tool_call",
        "summary": f"Queried IOC feed ({ioc_out['matched_count']}) and ChromaDB RAG ({mitre_out['count']} MITRE, {cve_out['count']} CVE).",
        "tool_name": "threat_intel_and_rag",
        "tool_input": {"query": q_text[:180]},
        "tool_output_preview": {"mitre": mitre_out["evidence_ids"], "cve": cve_out["evidence_ids"]},
        "evidence_ids": ioc_out["evidence_ids"] + mitre_out["evidence_ids"] + cve_out["evidence_ids"],
        "duration_ms": int((time.perf_counter() - t3) * 1000),
    }
    traces.append(tr3)
    _emit(event_callback, investigation_id, "agent_step", tr3)

    # Step 4: Single-pass generalist LLM reasoning
    t4 = time.perf_counter()
    payload = {
        "alert": alert_dict,
        "timeline": [
            {"event_id": t["event_id"], "ts": t["timestamp"], "src": t["source"], "summary": t["summary"]}
            for t in corr["timeline"]
        ],
        "user_context": u_ctx.get("profile"),
        "asset_context": a_ctx.get("assets"),
        "ioc_matches": ioc_out["matches"],
        "mitre_rag": [
            {"doc_id": r["doc_id"], "title": r["title"], "tactic": r["tactic"], "snippet": r["snippet"][:180]}
            for r in mitre_out["results"]
        ],
        "cve_rag": [
            {"doc_id": r["doc_id"], "title": r["title"], "severity": r["severity"], "snippet": r["snippet"][:180]}
            for r in cve_out["results"]
        ],
    }
    raw = invoke_json_llm(SINGLE_AGENT_BASELINE_PROMPT, json.dumps(payload, separators=(",", ":")))
    verdict = normalize_verdict(raw.get("verdict"))
    severity = normalize_severity(raw.get("severity"))
    if verdict == "false_positive":
        severity = "low"

    cited = list(raw.get("cited_evidence_ids", []) or [])
    citation_audit = verify_citations(cited_ids=cited, retrieved_evidence_ids=evidence_ids)
    retrieved_sources = {
        "logs": sum(1 for e in evidence if e["evidence_type"].endswith("_log")),
        "context": sum(1 for e in evidence if e["evidence_type"] in ("user_context", "asset_context")),
        "threat_intel": sum(1 for e in evidence if e["evidence_type"] in ("ioc_reputation", "mitre_attack_rag", "cve_rag")),
    }
    confidence_score, confidence_breakdown = compute_hybrid_confidence(
        llm_confidence=float(raw.get("llm_confidence", 0.78)),
        retrieved_sources=retrieved_sources,
        citation_audit=citation_audit,
        critic_review=None,
        architecture_mode="single_agent",
    )
    summary = str(raw.get("executive_summary") or "Single-agent investigation completed.")
    actions = raw.get("recommended_actions") or []
    evidence_quality_score, quality_audit = compute_evidence_quality(
        citation_audit=citation_audit,
        timeline=corr["timeline"],
        observed_evidence=evidence,
        recommended_actions=actions,
        executive_summary=summary,
    )
    requires_hitl, hitl_reasons = evaluate_hitl_requirement(
        verdict=verdict,
        severity=severity,
        confidence_score=confidence_score,
        critic_review=None,
        citation_audit=citation_audit,
    )

    tr4 = {
        "step_order": 4,
        "agent_name": "Single Agent (Tools + RAG)",
        "action_type": "synthesize",
        "summary": f"Single-agent decision: Verdict={verdict.upper()}, Severity={severity.upper()}, Confidence={confidence_score:.0%}.",
        "tool_name": None,
        "tool_input": None,
        "tool_output_preview": {"verdict": verdict, "severity": severity, "confidence_score": confidence_score},
        "evidence_ids": citation_audit["verified_citations"],
        "duration_ms": int((time.perf_counter() - t4) * 1000),
    }
    traces.append(tr4)
    _emit(event_callback, investigation_id, "agent_step", tr4)

    valid_pool = {eid.upper() for eid in evidence_ids}
    mitre_list = (
        []
        if verdict == "false_positive"
        else [
            m
            for m in (raw.get("matched_mitre_techniques", []) or [])
            if isinstance(m, dict) and str(m.get("technique_id", "")).upper() in valid_pool
        ]
    )
    cve_list = (
        []
        if verdict == "false_positive"
        else [
            c
            for c in (raw.get("matched_cves", []) or [])
            if isinstance(c, dict) and str(c.get("cve_id", "")).upper() in valid_pool
        ]
    )

    return {
        "investigation_id": investigation_id,
        "architecture_mode": "single_agent",
        "investigation_plan": [
            "Correlate logs, retrieve user/asset context, query IOC/MITRE/CVE RAG, and classify in one pass."
        ],
        "timeline": corr["timeline"],
        "observed_evidence": evidence,
        "retrieved_evidence_ids": evidence_ids,
        "log_analyst_findings": {},
        "context_findings": {},
        "threat_intel_findings": {},
        "critic_review": {"skipped": True, "critique_summary": "Not available in Single-Agent baseline."},
        "reinvestigation_round": 0,
        "verdict": verdict,
        "severity": severity,
        "confidence_score": confidence_score,
        "confidence_breakdown": confidence_breakdown,
        "evidence_quality_score": evidence_quality_score,
        "requires_human_approval": requires_hitl,
        "approval_reasons": hitl_reasons,
        "executive_summary": summary,
        "mitre_techniques": mitre_list,
        "cve_references": cve_list,
        "recommended_actions": actions,
        "verification_audit": {
            **citation_audit,
            **quality_audit,
            "retrieved_sources": retrieved_sources,
        },
        "traces": traces,
        "tool_calls_count": tool_calls,
    }
