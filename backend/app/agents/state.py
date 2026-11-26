"""Shared investigation state definitions for the SentinelAI LangGraph workflow."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, TypedDict


class InvestigationState(TypedDict, total=False):
    # Input alert (NEVER contains ground truth labels)
    investigation_id: str
    alert: Dict[str, Any]
    architecture_mode: str  # multi_agent | multi_agent_no_critic
    enable_critic: bool
    max_critic_loops: int

    # Orchestrator plan & delegation
    investigation_plan: List[str]
    delegated_tasks: Dict[str, str]

    # Shared canonical observed evidence ledger (strictly tool-backed)
    observed_evidence: List[Dict[str, Any]]
    retrieved_evidence_ids: List[str]
    timeline: List[Dict[str, Any]]
    observed_iocs: Dict[str, Any]

    # Specialist agent structured findings
    log_analyst_findings: Dict[str, Any]
    context_findings: Dict[str, Any]
    threat_intel_findings: Dict[str, Any]

    # Critic review & refinement loop
    critic_review: Dict[str, Any]
    reinvestigation_round: int
    needs_reinvestigation: bool
    reinvestigation_requests: List[Dict[str, Any]]

    # Final synthesized incident report & verification audit
    verdict: str
    severity: str
    confidence_score: float
    confidence_breakdown: Dict[str, Any]
    evidence_quality_score: float
    requires_human_approval: bool
    approval_reasons: List[str]
    executive_summary: str
    mitre_techniques: List[Dict[str, Any]]
    cve_references: List[Dict[str, Any]]
    recommended_actions: List[Dict[str, Any]]
    verification_audit: Dict[str, Any]

    # Full execution trace for transparency in UI & DB
    traces: List[Dict[str, Any]]
    tool_calls_count: int
    step_counter: int
    event_callback: Optional[Callable[[Dict[str, Any]], None]]
