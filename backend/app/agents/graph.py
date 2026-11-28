"""Full 5-Agent LangGraph investigation workflow for SentinelAI.

Agents:
  1. Orchestrator Agent (planning, delegation, final synthesis & structured report)
  2. Log Analyst Agent (read-only auth/network/endpoint log correlation & timeline)
  3. Context Agent (user profile, asset criticality, approved changes/travel, past alerts)
  4. Threat Intelligence Agent (ChromaDB RAG for MITRE ATT&CK & CVEs + IOC lookup)
  5. Critic Agent (evidence citation verification, gap detection, benign hypothesis review,
     and conditional re-investigation loop)
"""

from __future__ import annotations

import json
import time
from typing import Any, Callable, Dict, List, Optional

from langgraph.graph import END, START, StateGraph

from app.agents.prompts import (
    CONTEXT_AGENT_PROMPT,
    CRITIC_AGENT_PROMPT,
    LOG_ANALYST_PROMPT,
    ORCHESTRATOR_PLAN_PROMPT,
    ORCHESTRATOR_SYNTHESIS_PROMPT,
    THREAT_INTEL_PROMPT,
)
from app.agents.scoring import (
    compute_evidence_quality,
    compute_hybrid_confidence,
    evaluate_hitl_requirement,
    normalize_severity,
    normalize_verdict,
    verify_citations,
)
from app.agents.state import InvestigationState
from app.config import settings
from app.llm_provider import invoke_json_llm
from app.tools.context_tools import (
    get_asset_context,
    get_related_past_alerts,
    get_user_context,
)
from app.tools.log_tools import (
    correlate_events_and_build_timeline,
    search_authentication_logs,
    search_endpoint_logs,
    search_network_logs,
)
from app.tools.threat_intel_tools import (
    lookup_ioc_reputation,
    query_cve_rag,
    query_mitre_attack_rag,
)


def _emit(state: InvestigationState, event_type: str, payload: Dict[str, Any]) -> None:
    cb = state.get("event_callback")
    if cb:
        try:
            cb({"event": event_type, "investigation_id": state.get("investigation_id"), **payload})
        except Exception:
            pass


def _add_trace(
    state: InvestigationState,
    agent_name: str,
    action_type: str,
    summary: str,
    tool_name: Optional[str] = None,
    tool_input: Optional[Dict[str, Any]] = None,
    tool_output_preview: Optional[Dict[str, Any]] = None,
    evidence_ids: Optional[List[str]] = None,
    duration_ms: int = 0,
) -> Dict[str, Any]:
    traces = list(state.get("traces", []))
    step_order = int(state.get("step_counter", 0)) + 1
    entry = {
        "step_order": step_order,
        "agent_name": agent_name,
        "action_type": action_type,
        "summary": summary,
        "tool_name": tool_name,
        "tool_input": tool_input,
        "tool_output_preview": tool_output_preview,
        "evidence_ids": evidence_ids or [],
        "duration_ms": duration_ms,
    }
    traces.append(entry)
    _emit(state, "agent_step", entry)
    return {"traces": traces, "step_counter": step_order}


def _merge_evidence(
    existing: List[Dict[str, Any]],
    existing_ids: List[str],
    new_items: List[Dict[str, Any]],
) -> tuple[List[Dict[str, Any]], List[str]]:
    by_id = {item["id"]: item for item in existing}
    id_set = list(existing_ids)
    for item in new_items:
        eid = str(item["id"]).strip()
        if eid and eid not in by_id:
            by_id[eid] = item
            id_set.append(eid)
    return list(by_id.values()), id_set


# =====================================================================
# Node 1: Orchestrator Planning & Delegation
# =====================================================================
def orchestrator_plan_node(state: InvestigationState) -> Dict[str, Any]:
    t0 = time.perf_counter()
    alert = state["alert"]
    _emit(state, "agent_active", {"agent_name": "Orchestrator Agent", "phase": "planning"})

    user_prompt = (
        f"Incoming Security Alert:\n{json.dumps(alert, separators=(',', ':'))}\n\n"
        "Create an investigation plan and delegate tasks to the Log Analyst, Context, and Threat Intelligence agents."
    )
    plan_data = invoke_json_llm(ORCHESTRATOR_PLAN_PROMPT, user_prompt)
    plan_steps = plan_data.get("investigation_plan") or [
        "Correlate authentication, network, and endpoint logs around alert entities.",
        "Retrieve user profile, asset criticality, approved maintenance/travel context, and past alerts.",
        "Check IOC reputation and retrieve relevant MITRE ATT&CK techniques and CVEs via RAG.",
        "Audit evidence completeness and benign hypotheses via Critic Agent before final report.",
    ]
    delegated = plan_data.get("delegated_tasks") or {
        "log_analyst": "Correlate all logs around the alert user, host, and IPs.",
        "context_agent": "Check user profile, asset criticality, change tickets, travel, and past alerts.",
        "threat_intel": "Evaluate IOC reputation and retrieve MITRE ATT&CK and CVE context via RAG.",
    }
    dur_ms = int((time.perf_counter() - t0) * 1000)

    trace_upd = _add_trace(
        state,
        agent_name="Orchestrator Agent",
        action_type="plan",
        summary=f"Created {len(plan_steps)}-step investigation plan and delegated tasks to 3 specialist agents.",
        tool_output_preview={
            "plan": plan_steps,
            "initial_hypotheses": plan_data.get("initial_hypotheses", []),
        },
        duration_ms=dur_ms,
    )
    return {
        "investigation_plan": plan_steps,
        "delegated_tasks": delegated,
        **trace_upd,
    }


# =====================================================================
# Node 2: Log Analyst Agent
# =====================================================================
def log_analyst_node(state: InvestigationState) -> Dict[str, Any]:
    t0 = time.perf_counter()
    alert = state["alert"]
    task = state.get("delegated_tasks", {}).get("log_analyst", "Correlate all related security logs.")
    _emit(state, "agent_active", {"agent_name": "Log Analyst Agent", "phase": "log_analysis"})

    traces = list(state.get("traces", []))
    step_counter = int(state.get("step_counter", 0))
    tool_calls = int(state.get("tool_calls_count", 0))
    evidence = list(state.get("observed_evidence", []))
    evidence_ids = list(state.get("retrieved_evidence_ids", []))

    # Tool 1: Multi-source correlation & timeline construction
    t_tool = time.perf_counter()
    corr_input = {
        "user": alert.get("affected_user"),
        "host": alert.get("affected_host"),
        "source_ip": alert.get("source_ip"),
        "destination_ip": alert.get("destination_ip"),
        "indicators": alert.get("indicators", []),
        "reference_timestamp": alert.get("timestamp"),
        "window_hours": 0.5,
    }
    corr_out = correlate_events_and_build_timeline(**corr_input)
    tool_calls += 1
    step_counter += 1
    tr1 = {
        "step_order": step_counter,
        "agent_name": "Log Analyst Agent",
        "action_type": "tool_call",
        "summary": (
            f"Correlated {corr_out['correlated_count']} log events across "
            f"Auth ({corr_out['sources_breakdown']['authentication']}), "
            f"Network ({corr_out['sources_breakdown']['network']}), "
            f"Endpoint ({corr_out['sources_breakdown']['endpoint']})."
        ),
        "tool_name": "correlate_events_and_build_timeline",
        "tool_input": corr_input,
        "tool_output_preview": {
            "correlated_count": corr_out["correlated_count"],
            "sources_breakdown": corr_out["sources_breakdown"],
            "observed_iocs": corr_out["observed_iocs"],
        },
        "evidence_ids": corr_out["evidence_ids"],
        "duration_ms": int((time.perf_counter() - t_tool) * 1000),
    }
    traces.append(tr1)
    _emit(state, "agent_step", tr1)

    new_ev = [
        {
            "id": item["event_id"],
            "evidence_type": f"{item['source']}_log",
            "source_agent": "Log Analyst Agent",
            "timestamp": item["timestamp"],
            "title": f"[{item['source'].upper()}] {item.get('host') or 'unknown'} / {item.get('user') or 'unknown'}",
            "summary": item["summary"],
            "raw": item["raw"],
        }
        for item in corr_out["timeline"]
    ]
    evidence, evidence_ids = _merge_evidence(evidence, evidence_ids, new_ev)

    # Tool 2 (optional broader check if correlation found 0 events, e.g., custom submitted alert)
    extra_events = []
    if corr_out["correlated_count"] == 0:
        t_tool2 = time.perf_counter()
        kw = (alert.get("indicators") or [alert.get("affected_user") or alert.get("affected_host") or ""])[0]
        auth_extra = search_authentication_logs(keyword=kw or None, limit=5)
        net_extra = search_network_logs(keyword=kw or None, limit=5)
        end_extra = search_endpoint_logs(keyword=kw or None, limit=5)
        tool_calls += 3
        extra_events = auth_extra["events"] + net_extra["events"] + end_extra["events"]
        step_counter += 1
        tr_ex = {
            "step_order": step_counter,
            "agent_name": "Log Analyst Agent",
            "action_type": "tool_call",
            "summary": f"Ran broadened log searches across Auth/Network/Endpoint; found {len(extra_events)} event(s).",
            "tool_name": "search_logs_broad",
            "tool_input": {"keyword": kw},
            "tool_output_preview": {"count": len(extra_events)},
            "evidence_ids": [e["event_id"] for e in extra_events],
            "duration_ms": int((time.perf_counter() - t_tool2) * 1000),
        }
        traces.append(tr_ex)
        _emit(state, "agent_step", tr_ex)
        evidence, evidence_ids = _merge_evidence(
            evidence,
            evidence_ids,
            [
                {
                    "id": e["event_id"],
                    "evidence_type": f"{e['log_type']}_log",
                    "source_agent": "Log Analyst Agent",
                    "timestamp": e["timestamp"],
                    "title": f"[{e['log_type'].upper()}] {e.get('host') or 'unknown'}",
                    "summary": e.get("details", ""),
                    "raw": e,
                }
                for e in extra_events
            ],
        )

    # LLM Analysis over exact retrieved logs (compact schema for fast TPM-friendly inference)
    t_llm = time.perf_counter()
    compact_timeline = [
        {
            "event_id": item["event_id"],
            "timestamp": item["timestamp"],
            "source": item["source"],
            "host": item.get("host"),
            "user": item.get("user"),
            "summary": item["summary"],
            "raw_key_fields": {
                k: v
                for k, v in (item.get("raw") or {}).items()
                if k in ("event_code", "source_ip", "destination_ip", "destination_domain", "action", "status", "process_name", "parent_process", "command_line", "script_signed", "bytes_out", "geo", "auth_method")
            },
        }
        for item in corr_out["timeline"]
    ]
    prompt_payload = {
        "delegated_task": task,
        "alert": alert,
        "correlated_timeline": compact_timeline,
        "observed_iocs": corr_out["observed_iocs"],
        "extra_logs": extra_events[:4],
    }
    findings = invoke_json_llm(LOG_ANALYST_PROMPT, json.dumps(prompt_payload, separators=(",", ":")))
    step_counter += 1
    tr2 = {
        "step_order": step_counter,
        "agent_name": "Log Analyst Agent",
        "action_type": "analysis",
        "summary": findings.get("summary", "Completed forensic log correlation."),
        "tool_output_preview": {
            "assessment": findings.get("assessment"),
            "attack_progression_detected": findings.get("attack_progression_detected"),
            "suspicious_indicators": findings.get("suspicious_indicators", []),
            "benign_signals": findings.get("benign_signals", []),
        },
        "evidence_ids": findings.get("cited_evidence_ids", []),
        "duration_ms": int((time.perf_counter() - t_llm) * 1000),
    }
    traces.append(tr2)
    _emit(state, "agent_step", tr2)

    return {
        "timeline": corr_out["timeline"],
        "observed_iocs": corr_out["observed_iocs"],
        "observed_evidence": evidence,
        "retrieved_evidence_ids": evidence_ids,
        "log_analyst_findings": findings,
        "traces": traces,
        "step_counter": step_counter,
        "tool_calls_count": tool_calls,
    }


# =====================================================================
# Node 3: Context Agent
# =====================================================================
def context_agent_node(state: InvestigationState) -> Dict[str, Any]:
    alert = state["alert"]
    task = state.get("delegated_tasks", {}).get("context_agent", "Retrieve user, asset, and historical context.")
    _emit(state, "agent_active", {"agent_name": "Context Agent", "phase": "context_retrieval"})

    traces = list(state.get("traces", []))
    step_counter = int(state.get("step_counter", 0))
    tool_calls = int(state.get("tool_calls_count", 0))
    evidence = list(state.get("observed_evidence", []))
    evidence_ids = list(state.get("retrieved_evidence_ids", []))

    # Tool 1: User profile & authorized changes/travel
    t1 = time.perf_counter()
    user_ctx = get_user_context(alert.get("affected_user"))
    tool_calls += 1
    step_counter += 1
    tr_u = {
        "step_order": step_counter,
        "agent_name": "Context Agent",
        "action_type": "tool_call",
        "summary": (
            f"Retrieved user profile for '{alert.get('affected_user')}'"
            if user_ctx["found"]
            else f"No corporate directory entry for '{alert.get('affected_user')}'."
        ),
        "tool_name": "get_user_context",
        "tool_input": {"username": alert.get("affected_user")},
        "tool_output_preview": user_ctx.get("profile") or {"message": user_ctx.get("message")},
        "evidence_ids": user_ctx["evidence_ids"],
        "duration_ms": int((time.perf_counter() - t1) * 1000),
    }
    traces.append(tr_u)
    _emit(state, "agent_step", tr_u)

    if user_ctx["found"] and user_ctx["profile"]:
        p = user_ctx["profile"]
        evidence, evidence_ids = _merge_evidence(
            evidence,
            evidence_ids,
            [
                {
                    "id": p["user_id"],
                    "evidence_type": "user_context",
                    "source_agent": "Context Agent",
                    "timestamp": alert.get("timestamp"),
                    "title": f"User Profile: {p['full_name']} ({p['role']})",
                    "summary": f"Dept: {p['department']} | Privilege: {p['privilege_level']} | Notes: {p['risk_notes']}",
                    "raw": p,
                }
            ],
        )

    # Tool 2: Asset profile (check affected_host AND source_ip to catch scanner/VPN assets)
    t2 = time.perf_counter()
    asset_ctx = get_asset_context(
        hostname=alert.get("affected_host"),
        ip_address=alert.get("source_ip"),
    )
    tool_calls += 1
    step_counter += 1
    tr_a = {
        "step_order": step_counter,
        "agent_name": "Context Agent",
        "action_type": "tool_call",
        "summary": f"Retrieved {asset_ctx['count']} asset inventory record(s) for host/IP.",
        "tool_name": "get_asset_context",
        "tool_input": {
            "hostname": alert.get("affected_host"),
            "ip_address": alert.get("source_ip"),
        },
        "tool_output_preview": {"assets": asset_ctx["assets"]},
        "evidence_ids": asset_ctx["evidence_ids"],
        "duration_ms": int((time.perf_counter() - t2) * 1000),
    }
    traces.append(tr_a)
    _emit(state, "agent_step", tr_a)

    for a in asset_ctx["assets"]:
        evidence, evidence_ids = _merge_evidence(
            evidence,
            evidence_ids,
            [
                {
                    "id": a["asset_id"],
                    "evidence_type": "asset_context",
                    "source_agent": "Context Agent",
                    "timestamp": alert.get("timestamp"),
                    "title": f"Asset: {a['hostname']} (Criticality: {a['criticality'].upper()})",
                    "summary": f"OS: {a['os']} | Open CVEs: {', '.join(a['known_cves']) or 'None'} | {a['notes']}",
                    "raw": a,
                }
            ],
        )

    # Tool 3: Related historical alerts
    t3 = time.perf_counter()
    hist_ctx = get_related_past_alerts(
        username=alert.get("affected_user"),
        hostname=alert.get("affected_host"),
        source_ip=alert.get("source_ip"),
    )
    tool_calls += 1
    step_counter += 1
    tr_h = {
        "step_order": step_counter,
        "agent_name": "Context Agent",
        "action_type": "tool_call",
        "summary": f"Found {hist_ctx['count']} related historical alert(s).",
        "tool_name": "get_related_past_alerts",
        "tool_input": {
            "username": alert.get("affected_user"),
            "hostname": alert.get("affected_host"),
            "source_ip": alert.get("source_ip"),
        },
        "tool_output_preview": {"historical_alerts": hist_ctx["historical_alerts"]},
        "evidence_ids": hist_ctx["evidence_ids"],
        "duration_ms": int((time.perf_counter() - t3) * 1000),
    }
    traces.append(tr_h)
    _emit(state, "agent_step", tr_h)

    for h in hist_ctx["historical_alerts"]:
        evidence, evidence_ids = _merge_evidence(
            evidence,
            evidence_ids,
            [
                {
                    "id": h["history_id"],
                    "evidence_type": "historical_alert",
                    "source_agent": "Context Agent",
                    "timestamp": h["date"],
                    "title": f"Past Alert ({h['resolution']}): {h['title']}",
                    "summary": h["notes"],
                    "raw": h,
                }
            ],
        )

    # LLM context assessment
    t_llm = time.perf_counter()
    payload = {
        "delegated_task": task,
        "alert": alert,
        "user_context": user_ctx,
        "asset_context": asset_ctx,
        "historical_alerts": hist_ctx,
        "log_summary": state.get("log_analyst_findings", {}).get("summary", ""),
    }
    findings = invoke_json_llm(CONTEXT_AGENT_PROMPT, json.dumps(payload, separators=(",", ":")))
    # Carry discovered asset CVEs cleanly for the Threat Intel Agent
    asset_cves = sorted(
        {cve for a in asset_ctx["assets"] for cve in a.get("known_cves", [])}
    )
    findings["discovered_asset_cves"] = asset_cves

    step_counter += 1
    tr_llm = {
        "step_order": step_counter,
        "agent_name": "Context Agent",
        "action_type": "analysis",
        "summary": findings.get("summary", "Completed user and asset context assessment."),
        "tool_output_preview": {
            "asset_criticality": findings.get("asset_criticality"),
            "has_approved_authorization": findings.get("has_approved_authorization"),
            "authorization_details": findings.get("authorization_details"),
            "context_verdict_hint": findings.get("context_verdict_hint"),
        },
        "evidence_ids": findings.get("cited_evidence_ids", []),
        "duration_ms": int((time.perf_counter() - t_llm) * 1000),
    }
    traces.append(tr_llm)
    _emit(state, "agent_step", tr_llm)

    return {
        "observed_evidence": evidence,
        "retrieved_evidence_ids": evidence_ids,
        "context_findings": findings,
        "traces": traces,
        "step_counter": step_counter,
        "tool_calls_count": tool_calls,
    }


# =====================================================================
# Node 4: Threat Intelligence Agent (RAG + IOC Lookup)
# =====================================================================
def threat_intel_node(state: InvestigationState) -> Dict[str, Any]:
    alert = state["alert"]
    task = state.get("delegated_tasks", {}).get("threat_intel", "Retrieve IOC reputation, MITRE ATT&CK, and CVE context.")
    _emit(state, "agent_active", {"agent_name": "Threat Intelligence Agent", "phase": "threat_intel"})

    traces = list(state.get("traces", []))
    step_counter = int(state.get("step_counter", 0))
    tool_calls = int(state.get("tool_calls_count", 0))
    evidence = list(state.get("observed_evidence", []))
    evidence_ids = list(state.get("retrieved_evidence_ids", []))

    observed_iocs = state.get("observed_iocs", {})
    ioc_candidates = list(
        {
            *(alert.get("indicators", []) or []),
            *(observed_iocs.get("ips", []) or []),
            *(observed_iocs.get("domains", []) or []),
            *([alert["source_ip"]] if alert.get("source_ip") else []),
            *([alert["destination_ip"]] if alert.get("destination_ip") else []),
        }
    )

    # Tool 1: IOC reputation lookup
    t1 = time.perf_counter()
    ioc_out = lookup_ioc_reputation(ioc_candidates)
    tool_calls += 1
    step_counter += 1
    tr_ioc = {
        "step_order": step_counter,
        "agent_name": "Threat Intelligence Agent",
        "action_type": "tool_call",
        "summary": f"Checked {ioc_out['checked_count']} indicator(s); matched {ioc_out['matched_count']} in threat feed/allowlist.",
        "tool_name": "lookup_ioc_reputation",
        "tool_input": {"indicators": ioc_candidates},
        "tool_output_preview": {"matches": ioc_out["matches"]},
        "evidence_ids": ioc_out["evidence_ids"],
        "duration_ms": int((time.perf_counter() - t1) * 1000),
    }
    traces.append(tr_ioc)
    _emit(state, "agent_step", tr_ioc)

    for m in ioc_out["matches"]:
        evidence, evidence_ids = _merge_evidence(
            evidence,
            evidence_ids,
            [
                {
                    "id": m["ioc_id"],
                    "evidence_type": "ioc_reputation",
                    "source_agent": "Threat Intelligence Agent",
                    "timestamp": alert.get("timestamp"),
                    "title": f"IOC {m['indicator']} — {m['reputation'].upper()}",
                    "summary": f"{m['category']} (Source: {m['source']}, Confidence: {m['confidence']})",
                    "raw": m,
                }
            ],
        )

    # Build rich semantic RAG query from alert + correlated logs
    log_summary = state.get("log_analyst_findings", {}).get("summary", "")
    log_inds = " ".join(state.get("log_analyst_findings", {}).get("suspicious_indicators", []))
    procs = " ".join(observed_iocs.get("processes", []))
    rag_query = f"{alert.get('title', '')} {alert.get('description', '')} {log_summary} {log_inds} {procs}".strip()

    # Tool 2: MITRE ATT&CK ChromaDB RAG search
    t2 = time.perf_counter()
    mitre_out = query_mitre_attack_rag(query=rag_query, top_k=5)
    tool_calls += 1
    step_counter += 1
    tr_m = {
        "step_order": step_counter,
        "agent_name": "Threat Intelligence Agent",
        "action_type": "tool_call",
        "summary": f"Retrieved {mitre_out['count']} MITRE ATT&CK techniques from ChromaDB ({mitre_out['embedding_backend']}).",
        "tool_name": "query_mitre_attack_rag",
        "tool_input": {"query": rag_query[:220], "top_k": 5},
        "tool_output_preview": {
            "hits": [
                {"id": r["doc_id"], "title": r["title"], "score": r["similarity_score"]}
                for r in mitre_out["results"]
            ]
        },
        "evidence_ids": mitre_out["evidence_ids"],
        "duration_ms": int((time.perf_counter() - t2) * 1000),
    }
    traces.append(tr_m)
    _emit(state, "agent_step", tr_m)

    for r in mitre_out["results"]:
        evidence, evidence_ids = _merge_evidence(
            evidence,
            evidence_ids,
            [
                {
                    "id": r["doc_id"],
                    "evidence_type": "mitre_rag",
                    "source_agent": "Threat Intelligence Agent",
                    "timestamp": alert.get("timestamp"),
                    "title": r["title"],
                    "summary": f"Tactic: {r['tactic']} (Similarity: {r['similarity_score']}) — {r['snippet'][:220]}",
                    "raw": r["details"],
                }
            ],
        )

    # Tool 3: CVE ChromaDB RAG search + exact lookup for asset CVEs
    explicit_cves = list(
        set(observed_iocs.get("cves_mentioned", []) or [])
        | set(state.get("context_findings", {}).get("discovered_asset_cves", []) or [])
    )
    t3 = time.perf_counter()
    cve_out = query_cve_rag(query=rag_query, explicit_cve_ids=explicit_cves, top_k=3)
    tool_calls += 1
    step_counter += 1
    tr_c = {
        "step_order": step_counter,
        "agent_name": "Threat Intelligence Agent",
        "action_type": "tool_call",
        "summary": f"Retrieved {cve_out['count']} CVE records from ChromaDB RAG (explicit CVEs checked: {explicit_cves or 'none'}).",
        "tool_name": "query_cve_rag",
        "tool_input": {"query": rag_query[:180], "explicit_cve_ids": explicit_cves, "top_k": 3},
        "tool_output_preview": {
            "hits": [
                {"id": r["doc_id"], "title": r["title"], "score": r["similarity_score"]}
                for r in cve_out["results"]
            ]
        },
        "evidence_ids": cve_out["evidence_ids"],
        "duration_ms": int((time.perf_counter() - t3) * 1000),
    }
    traces.append(tr_c)
    _emit(state, "agent_step", tr_c)

    for r in cve_out["results"]:
        evidence, evidence_ids = _merge_evidence(
            evidence,
            evidence_ids,
            [
                {
                    "id": r["doc_id"],
                    "evidence_type": "cve_rag",
                    "source_agent": "Threat Intelligence Agent",
                    "timestamp": alert.get("timestamp"),
                    "title": r["title"],
                    "summary": f"Severity: {r['severity'].upper()} (Similarity: {r['similarity_score']}) — {r['snippet'][:220]}",
                    "raw": r["details"],
                }
            ],
        )

    # LLM threat intelligence synthesis (compact RAG snippets to stay well within free-tier TPM)
    t_llm = time.perf_counter()
    payload = {
        "delegated_task": task,
        "alert": {k: alert.get(k) for k in ("alert_id", "title", "category", "description", "affected_user", "affected_host", "source_ip", "indicators")},
        "log_summary": state.get("log_analyst_findings", {}).get("summary", ""),
        "log_indicators": state.get("log_analyst_findings", {}).get("suspicious_indicators", []),
        "context_summary": {
            "has_approved_authorization": state.get("context_findings", {}).get("has_approved_authorization"),
            "authorization_details": state.get("context_findings", {}).get("authorization_details"),
            "asset_cves": explicit_cves,
        },
        "ioc_reputation_results": ioc_out["matches"],
        "mitre_rag_results": [
            {"doc_id": r["doc_id"], "title": r["title"], "tactic": r["tactic"], "score": r["similarity_score"], "snippet": r["snippet"][:200]}
            for r in mitre_out["results"]
        ],
        "cve_rag_results": [
            {"doc_id": r["doc_id"], "title": r["title"], "severity": r["severity"], "score": r["similarity_score"], "snippet": r["snippet"][:200]}
            for r in cve_out["results"]
        ],
    }
    findings = invoke_json_llm(THREAT_INTEL_PROMPT, json.dumps(payload, separators=(",", ":")))
    step_counter += 1
    tr_llm = {
        "step_order": step_counter,
        "agent_name": "Threat Intelligence Agent",
        "action_type": "analysis",
        "summary": findings.get("summary", "Completed Threat Intelligence & RAG mapping."),
        "tool_output_preview": {
            "ioc_assessment": findings.get("ioc_assessment"),
            "threat_level": findings.get("threat_level"),
            "matched_mitre": [
                m.get("technique_id") if isinstance(m, dict) else str(m)
                for m in (findings.get("matched_mitre_techniques") or [])
            ],
            "matched_cves": [
                c.get("cve_id") if isinstance(c, dict) else str(c)
                for c in (findings.get("matched_cves") or [])
            ],
        },
        "evidence_ids": findings.get("cited_evidence_ids", []),
        "duration_ms": int((time.perf_counter() - t_llm) * 1000),
    }
    traces.append(tr_llm)
    _emit(state, "agent_step", tr_llm)

    return {
        "observed_evidence": evidence,
        "retrieved_evidence_ids": evidence_ids,
        "threat_intel_findings": findings,
        "traces": traces,
        "step_counter": step_counter,
        "tool_calls_count": tool_calls,
    }


# =====================================================================
# Node 5: Critic Agent (Verification, Gap Check, Benign Challenge)
# =====================================================================
def critic_agent_node(state: InvestigationState) -> Dict[str, Any]:
    if not state.get("enable_critic", True):
        return {
            "critic_review": {
                "skipped": True,
                "critique_summary": "Critic Agent disabled (multi_agent_no_critic ablation mode).",
            },
            "needs_reinvestigation": False,
        }

    t0 = time.perf_counter()
    _emit(state, "agent_active", {"agent_name": "Critic Agent", "phase": "critique"})

    round_num = int(state.get("reinvestigation_round", 0))
    max_loops = int(state.get("max_critic_loops", settings.max_critic_loops))

    # Deterministic citation check across all specialist outputs BEFORE LLM critique
    specialist_citations = (
        list(state.get("log_analyst_findings", {}).get("cited_evidence_ids", []) or [])
        + list(state.get("context_findings", {}).get("cited_evidence_ids", []) or [])
        + list(state.get("threat_intel_findings", {}).get("cited_evidence_ids", []) or [])
    )
    det_audit = verify_citations(
        cited_ids=specialist_citations,
        retrieved_evidence_ids=state.get("retrieved_evidence_ids", []),
    )

    payload = {
        "alert": {k: state["alert"].get(k) for k in ("alert_id", "title", "category", "description", "affected_user", "affected_host", "source_ip")},
        "reinvestigation_round": round_num,
        "max_critic_loops": max_loops,
        "deterministic_citation_audit": det_audit,
        "retrieved_evidence_ids": state.get("retrieved_evidence_ids", []),
        "observed_evidence_summaries": [
            {"id": e["id"], "type": e["evidence_type"], "title": e["title"], "summary": e["summary"][:140]}
            for e in state.get("observed_evidence", [])
        ],
        "log_analyst_findings": state.get("log_analyst_findings", {}),
        "context_findings": state.get("context_findings", {}),
        "threat_intel_findings": state.get("threat_intel_findings", {}),
    }

    review = invoke_json_llm(CRITIC_AGENT_PROMPT, json.dumps(payload, separators=(",", ":")))
    review["deterministic_citation_audit"] = det_audit
    review["round"] = round_num

    # Enforce hard loop limit so graph always terminates cleanly
    requested_reinv = bool(review.get("needs_reinvestigation", False))
    requests = review.get("reinvestigation_requests", []) or []
    will_reinvestigate = requested_reinv and len(requests) > 0 and round_num < max_loops
    review["needs_reinvestigation"] = will_reinvestigate

    dur_ms = int((time.perf_counter() - t0) * 1000)
    trace_upd = _add_trace(
        state,
        agent_name="Critic Agent",
        action_type="critique",
        summary=review.get("critique_summary", "Completed independent evidence verification."),
        tool_output_preview={
            "verification_status": review.get("evidence_verification_status"),
            "hallucinated_citations": det_audit["hallucinated_citations"],
            "benign_explanation_assessment": review.get("benign_explanation_assessment"),
            "recommended_verdict": review.get("recommended_verdict_adjustment"),
            "recommended_severity": review.get("recommended_severity_adjustment"),
            "needs_reinvestigation": will_reinvestigate,
        },
        evidence_ids=det_audit["verified_citations"],
        duration_ms=dur_ms,
    )

    return {
        "critic_review": review,
        "needs_reinvestigation": will_reinvestigate,
        "reinvestigation_requests": requests if will_reinvestigate else [],
        **trace_upd,
    }


# =====================================================================
# Node 5b: Targeted Re-Investigation (Triggered by Critic if Gap Found)
# =====================================================================
def reinvestigate_node(state: InvestigationState) -> Dict[str, Any]:
    t0 = time.perf_counter()
    requests = state.get("reinvestigation_requests", [])
    round_num = int(state.get("reinvestigation_round", 0)) + 1
    _emit(state, "agent_active", {"agent_name": "Orchestrator Agent", "phase": "reinvestigate"})

    traces = list(state.get("traces", []))
    step_counter = int(state.get("step_counter", 0))
    tool_calls = int(state.get("tool_calls_count", 0))
    evidence = list(state.get("observed_evidence", []))
    evidence_ids = list(state.get("retrieved_evidence_ids", []))
    alert = state["alert"]

    followup_notes: List[str] = []

    for req in requests[:2]:
        if isinstance(req, dict):
            target = str(req.get("target_agent", "")).lower()
            query = str(req.get("query", "")).strip()
        else:
            query = str(req).strip()
            low_q = query.lower()
            if any(w in low_q for w in ("user", "asset", "ticket", "travel", "history")):
                target = "context"
            elif any(w in low_q for w in ("log", "auth", "network", "endpoint", "process", "event")):
                target = "log"
            else:
                target = "threat_intel"

        if "log" in target:
            # Run wider 48h log check across all sources
            res = correlate_events_and_build_timeline(
                user=alert.get("affected_user"),
                host=alert.get("affected_host"),
                source_ip=alert.get("source_ip"),
                destination_ip=alert.get("destination_ip"),
                indicators=alert.get("indicators", []),
                reference_timestamp=alert.get("timestamp"),
                window_hours=48,
            )
            tool_calls += 1
            new_ev = [
                {
                    "id": item["event_id"],
                    "evidence_type": f"{item['source']}_log",
                    "source_agent": "Log Analyst Agent (Follow-up)",
                    "timestamp": item["timestamp"],
                    "title": f"[{item['source'].upper()}] {item.get('host') or 'unknown'}",
                    "summary": item["summary"],
                    "raw": item["raw"],
                }
                for item in res["timeline"]
            ]
            evidence, evidence_ids = _merge_evidence(evidence, evidence_ids, new_ev)
            followup_notes.append(f"Widened log correlation (48h) for '{query}': {res['correlated_count']} event(s).")

        elif "context" in target:
            extra_asset = get_asset_context(
                hostname=alert.get("affected_host"),
                ip_address=alert.get("destination_ip") or alert.get("source_ip"),
            )
            tool_calls += 1
            for a in extra_asset["assets"]:
                evidence, evidence_ids = _merge_evidence(
                    evidence,
                    evidence_ids,
                    [
                        {
                            "id": a["asset_id"],
                            "evidence_type": "asset_context",
                            "source_agent": "Context Agent (Follow-up)",
                            "timestamp": alert.get("timestamp"),
                            "title": f"Asset: {a['hostname']} (Criticality: {a['criticality'].upper()})",
                            "summary": a["notes"],
                            "raw": a,
                        }
                    ],
                )
            followup_notes.append(f"Follow-up context lookup for '{query}': {extra_asset['count']} asset(s) verified.")

        else:
            mitre_f = query_mitre_attack_rag(query=query or alert.get("description", ""), top_k=3)
            cve_f = query_cve_rag(query=query or alert.get("description", ""), top_k=2)
            tool_calls += 2
            for r in mitre_f["results"] + cve_f["results"]:
                evidence, evidence_ids = _merge_evidence(
                    evidence,
                    evidence_ids,
                    [
                        {
                            "id": r["doc_id"],
                            "evidence_type": f"{r['source_type']}_rag",
                            "source_agent": "Threat Intelligence Agent (Follow-up)",
                            "timestamp": alert.get("timestamp"),
                            "title": r["title"],
                            "summary": r["snippet"][:220],
                            "raw": r["details"],
                        }
                    ],
                )
            followup_notes.append(
                f"Follow-up RAG retrieval for '{query}': {mitre_f['count']} MITRE + {cve_f['count']} CVE hits."
            )

    step_counter += 1
    tr = {
        "step_order": step_counter,
        "agent_name": "Orchestrator Agent",
        "action_type": "reinvestigate",
        "summary": f"Executed Critic follow-up round #{round_num}: " + " | ".join(followup_notes),
        "tool_output_preview": {"followup_notes": followup_notes},
        "evidence_ids": evidence_ids[-6:],
        "duration_ms": int((time.perf_counter() - t0) * 1000),
    }
    traces.append(tr)
    _emit(state, "agent_step", tr)

    return {
        "reinvestigation_round": round_num,
        "needs_reinvestigation": False,
        "observed_evidence": evidence,
        "retrieved_evidence_ids": evidence_ids,
        "traces": traces,
        "step_counter": step_counter,
        "tool_calls_count": tool_calls,
    }


# =====================================================================
# Critic adjustment evidence gate (deterministic)
# =====================================================================
_VERDICT_RANK = {"false_positive": 0, "suspicious": 1, "confirmed_incident": 2}


def gate_critic_adjustment(state: InvestigationState) -> Dict[str, Any]:
    """Decide whether the Critic's verdict/severity recommendation may influence the final report.

    The Critic is a reviewer, not a judge: its recommendation is passed to the Orchestrator only when
    it is backed by evidence. Rules:
      * Escalations (to confirmed_incident) are always passed on: under-escalation is the costlier
        error and HITL review applies to them anyway.
      * A false_positive recommendation needs an authorization record: the Context Agent found an
        approved change/travel/scanner authorization, or Threat Intel found the indicator allowlisted.
      * A recommendation of "suspicious" (a possible downgrade) needs a substantive problem: major
        evidence gaps or unsupported claims. Verified evidence with only minor gaps is not enough.
    A rejected recommendation is removed so the Orchestrator decides from the specialist evidence.
    """
    review = dict(state.get("critic_review") or {})
    if not review or review.get("skipped"):
        return review

    rec_v = normalize_verdict(review.get("recommended_verdict_adjustment")) if review.get(
        "recommended_verdict_adjustment"
    ) else None
    ctx = state.get("context_findings", {}) or {}
    ti = state.get("threat_intel_findings", {}) or {}
    pool = {str(e).upper() for e in state.get("retrieved_evidence_ids", [])}
    support = [str(i) for i in (review.get("adjustment_evidence_ids") or []) if str(i).upper() in pool]
    status = str(review.get("evidence_verification_status", "")).lower()
    unsupported = [c for c in (review.get("unsupported_claims") or []) if c]

    accepted, reason = True, "No verdict recommendation to gate."
    if rec_v == "confirmed_incident":
        reason = "Escalation recommendations are always considered."
    elif rec_v == "false_positive":
        authorized = bool(ctx.get("has_approved_authorization")) or str(ti.get("ioc_assessment", "")).lower() == "benign_allowlisted"
        accepted = authorized
        reason = (
            "Benign verdict backed by an authorization record (approved change/travel/scanner or allowlisted indicator)."
            if authorized
            else "Rejected: no retrieved authorization record supports a false-positive verdict."
        )
    elif rec_v == "suspicious":
        substantive = status == "major_gaps" or bool(unsupported)
        accepted = substantive
        reason = (
            "Accepted: Critic reported major evidence gaps or unsupported claims."
            if substantive
            else "Rejected: evidence was verified without major gaps, so a downgrade is not justified."
        )

    review["adjustment_gate"] = {
        "recommended_verdict": rec_v,
        "accepted": accepted,
        "reason": reason,
        "verified_support_ids": support,
    }
    if not accepted:
        review.pop("recommended_verdict_adjustment", None)
        review.pop("recommended_severity_adjustment", None)
    return review


# =====================================================================
# Node 6: Orchestrator Final Synthesis
# =====================================================================
def orchestrator_synthesize_node(state: InvestigationState) -> Dict[str, Any]:
    t0 = time.perf_counter()
    _emit(state, "agent_active", {"agent_name": "Orchestrator Agent", "phase": "synthesis"})

    gated_review = gate_critic_adjustment(state) if state.get("enable_critic", True) else state.get("critic_review", {})
    payload = {
        "alert": state["alert"],
        "retrieved_evidence_ids": state.get("retrieved_evidence_ids", []),
        "log_analyst_findings": state.get("log_analyst_findings", {}),
        "context_findings": state.get("context_findings", {}),
        "threat_intel_findings": state.get("threat_intel_findings", {}),
        "critic_review": gated_review,
    }
    synth = invoke_json_llm(ORCHESTRATOR_SYNTHESIS_PROMPT, json.dumps(payload, separators=(",", ":")))

    verdict = normalize_verdict(synth.get("verdict"))
    severity = normalize_severity(synth.get("severity"))
    if verdict == "false_positive":
        severity = "low"

    executive_summary = str(
        synth.get("executive_summary")
        or state.get("log_analyst_findings", {}).get("summary")
        or "Investigation completed."
    )
    recommended_actions = synth.get("recommended_actions") or [
        {
            "action": "Review observed evidence and document triage closure.",
            "priority": "medium",
            "impact_level": "low",
            "rationale": "Standard SOC documentation requirement.",
        }
    ]

    # Collect cited IDs & run deterministic citation verification
    cited_ids = list(synth.get("cited_evidence_ids", []) or [])
    if not cited_ids:
        cited_ids = (
            list(state.get("log_analyst_findings", {}).get("cited_evidence_ids", []) or [])
            + list(state.get("context_findings", {}).get("cited_evidence_ids", []) or [])
            + list(state.get("threat_intel_findings", {}).get("cited_evidence_ids", []) or [])
        )

    citation_audit = verify_citations(
        cited_ids=cited_ids,
        retrieved_evidence_ids=state.get("retrieved_evidence_ids", []),
    )

    # Filter MITRE & CVE references strictly against retrieved RAG pool so zero ungrounded IDs slip through
    valid_pool = {eid.upper() for eid in state.get("retrieved_evidence_ids", [])}
    raw_mitre = state.get("threat_intel_findings", {}).get("matched_mitre_techniques", []) or []
    raw_cves = state.get("threat_intel_findings", {}).get("matched_cves", []) or []

    mitre_techniques = (
        []
        if verdict == "false_positive"
        else [
            m
            for m in raw_mitre
            if isinstance(m, dict) and str(m.get("technique_id", "")).upper() in valid_pool
        ]
    )
    cve_references = (
        []
        if verdict == "false_positive"
        else [
            c
            for c in raw_cves
            if isinstance(c, dict) and str(c.get("cve_id", "")).upper() in valid_pool
        ]
    )

    # Source coverage counts for hybrid confidence
    ev_list = state.get("observed_evidence", [])
    retrieved_sources = {
        "logs": sum(1 for e in ev_list if e["evidence_type"].endswith("_log")),
        "context": sum(1 for e in ev_list if e["evidence_type"] in ("user_context", "asset_context", "historical_alert")),
        "threat_intel": sum(1 for e in ev_list if e["evidence_type"] in ("ioc_reputation", "mitre_rag", "cve_rag")),
    }

    arch_mode = state.get("architecture_mode", "multi_agent")
    confidence_score, confidence_breakdown = compute_hybrid_confidence(
        llm_confidence=float(synth.get("llm_confidence", 0.8)),
        retrieved_sources=retrieved_sources,
        citation_audit=citation_audit,
        critic_review=state.get("critic_review") if state.get("enable_critic", True) else None,
        architecture_mode=arch_mode,
    )

    evidence_quality_score, quality_audit = compute_evidence_quality(
        citation_audit=citation_audit,
        timeline=state.get("timeline", []),
        observed_evidence=ev_list,
        recommended_actions=recommended_actions,
        executive_summary=executive_summary,
    )

    requires_hitl, hitl_reasons = evaluate_hitl_requirement(
        verdict=verdict,
        severity=severity,
        confidence_score=confidence_score,
        critic_review=state.get("critic_review") if state.get("enable_critic", True) else None,
        citation_audit=citation_audit,
    )

    verification_audit = {
        **citation_audit,
        **quality_audit,
        "retrieved_sources": retrieved_sources,
    }

    dur_ms = int((time.perf_counter() - t0) * 1000)
    trace_upd = _add_trace(
        state,
        agent_name="Orchestrator Agent",
        action_type="synthesize",
        summary=(
            f"Finalized report: Verdict={verdict.upper()}, Severity={severity.upper()}, "
            f"Confidence={confidence_score:.0%}, HITL={'REQUIRED' if requires_hitl else 'Not Required'}."
        ),
        tool_output_preview={
            "verdict": verdict,
            "severity": severity,
            "confidence_score": confidence_score,
            "evidence_quality_score": evidence_quality_score,
            "requires_human_approval": requires_hitl,
            "critic_adjustment_gate": (gated_review or {}).get("adjustment_gate"),
        },
        evidence_ids=citation_audit["verified_citations"],
        duration_ms=dur_ms,
    )

    return {
        "verdict": verdict,
        "severity": severity,
        "confidence_score": confidence_score,
        "confidence_breakdown": confidence_breakdown,
        "evidence_quality_score": evidence_quality_score,
        "requires_human_approval": requires_hitl,
        "approval_reasons": hitl_reasons,
        "executive_summary": executive_summary,
        "mitre_techniques": mitre_techniques,
        "cve_references": cve_references,
        "recommended_actions": recommended_actions,
        "verification_audit": verification_audit,
        **(
            {"critic_review": {**(state.get("critic_review") or {}), "adjustment_gate": gated_review.get("adjustment_gate")}}
            if isinstance(gated_review, dict) and gated_review.get("adjustment_gate")
            else {}
        ),
        **trace_upd,
    }


def _route_after_critic(state: InvestigationState) -> str:
    if state.get("needs_reinvestigation"):
        return "reinvestigate"
    return "orchestrator_synthesize"


def build_sentinel_graph():
    """Compile the SentinelAI 5-agent LangGraph StateGraph."""
    builder = StateGraph(InvestigationState)

    builder.add_node("orchestrator_plan", orchestrator_plan_node)
    builder.add_node("log_analyst", log_analyst_node)
    builder.add_node("context_agent", context_agent_node)
    builder.add_node("threat_intel", threat_intel_node)
    builder.add_node("critic_agent", critic_agent_node)
    builder.add_node("reinvestigate", reinvestigate_node)
    builder.add_node("orchestrator_synthesize", orchestrator_synthesize_node)

    builder.add_edge(START, "orchestrator_plan")
    builder.add_edge("orchestrator_plan", "log_analyst")
    builder.add_edge("log_analyst", "context_agent")
    builder.add_edge("context_agent", "threat_intel")
    builder.add_edge("threat_intel", "critic_agent")
    builder.add_conditional_edges(
        "critic_agent",
        _route_after_critic,
        {
            "reinvestigate": "reinvestigate",
            "orchestrator_synthesize": "orchestrator_synthesize",
        },
    )
    builder.add_edge("reinvestigate", "critic_agent")
    builder.add_edge("orchestrator_synthesize", END)

    return builder.compile()


_compiled_graph = None


def get_sentinel_graph():
    global _compiled_graph
    if _compiled_graph is None:
        _compiled_graph = build_sentinel_graph()
    return _compiled_graph


def run_multi_agent_investigation(
    investigation_id: str,
    alert_dict: Dict[str, Any],
    enable_critic: bool = True,
    event_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> InvestigationState:
    """Execute the complete LangGraph multi-agent workflow (with or without Critic ablation)."""
    graph = get_sentinel_graph()
    initial_state: InvestigationState = {
        "investigation_id": investigation_id,
        "alert": alert_dict,
        "architecture_mode": "multi_agent" if enable_critic else "multi_agent_no_critic",
        "enable_critic": enable_critic,
        "max_critic_loops": settings.max_critic_loops,
        "observed_evidence": [],
        "retrieved_evidence_ids": [],
        "timeline": [],
        "observed_iocs": {},
        "traces": [],
        "tool_calls_count": 0,
        "step_counter": 0,
        "reinvestigation_round": 0,
        "needs_reinvestigation": False,
        "reinvestigation_requests": [],
        "event_callback": event_callback,
    }
    return graph.invoke(initial_state)
