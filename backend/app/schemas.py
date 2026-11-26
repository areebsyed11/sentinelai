"""Pydantic request and response schemas for the SentinelAI REST API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

VerdictType = Literal["false_positive", "suspicious", "confirmed_incident"]
SeverityType = Literal["low", "medium", "high", "critical"]
ArchitectureMode = Literal[
    "multi_agent",
    "multi_agent_no_critic",
    "single_agent",
    "single_prompt",
]


class AlertCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=255)
    category: str = Field(
        default="suspicious_login",
        description="brute_force | suspicious_login | phishing | suspicious_powershell | benign_lookalike | custom",
    )
    source_system: str = Field(default="Custom SIEM Rule")
    initial_severity: SeverityType = "medium"
    description: str = Field(..., min_length=5)
    timestamp: Optional[str] = None
    affected_user: Optional[str] = None
    affected_host: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    indicators: List[str] = Field(default_factory=list)
    raw_alert_payload: Dict[str, Any] = Field(default_factory=dict)


class AlertOut(BaseModel):
    id: str
    scenario_id: Optional[str] = None
    title: str
    category: str
    source_system: str
    initial_severity: str
    description: str
    timestamp: str
    affected_user: Optional[str] = None
    affected_host: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    indicators: List[str] = Field(default_factory=list)
    is_benchmark_scenario: bool = False
    status: str
    created_at: datetime
    latest_investigation_id: Optional[str] = None
    latest_verdict: Optional[str] = None
    latest_severity: Optional[str] = None
    latest_confidence: Optional[float] = None
    latest_approval_status: Optional[str] = None

    model_config = {"from_attributes": True}


class StartInvestigationRequest(BaseModel):
    alert_id: str
    architecture_mode: ArchitectureMode = "multi_agent"


class AgentTraceOut(BaseModel):
    id: int
    step_order: int
    agent_name: str
    action_type: str
    summary: str
    tool_name: Optional[str] = None
    tool_input: Optional[Dict[str, Any]] = None
    tool_output_preview: Optional[Dict[str, Any]] = None
    evidence_ids: List[str] = Field(default_factory=list)
    duration_ms: int = 0
    created_at: datetime

    model_config = {"from_attributes": True}


class HumanApprovalCreate(BaseModel):
    reviewer_name: str = Field(default="SOC Lead Analyst", min_length=2, max_length=128)
    decision: Literal["approved", "modified", "rejected"]
    override_verdict: Optional[VerdictType] = None
    override_severity: Optional[SeverityType] = None
    approved_actions: List[str] = Field(default_factory=list)
    notes: str = ""


class HumanApprovalOut(BaseModel):
    id: int
    investigation_id: str
    reviewer_name: str
    decision: str
    override_verdict: Optional[str] = None
    override_severity: Optional[str] = None
    approved_actions: List[str] = Field(default_factory=list)
    notes: str
    created_at: datetime

    model_config = {"from_attributes": True}


class InvestigationSummaryOut(BaseModel):
    id: str
    alert_id: str
    alert_title: Optional[str] = None
    alert_category: Optional[str] = None
    architecture_mode: str
    llm_provider: str
    llm_model: str
    status: str
    verdict: Optional[str] = None
    severity: Optional[str] = None
    confidence_score: Optional[float] = None
    evidence_quality_score: Optional[float] = None
    requires_human_approval: bool = False
    approval_status: str
    tool_calls_count: int = 0
    critic_loops_used: int = 0
    duration_seconds: Optional[float] = None
    started_at: datetime
    completed_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class InvestigationDetailOut(InvestigationSummaryOut):
    approval_reasons: List[str] = Field(default_factory=list)
    confidence_breakdown: Dict[str, Any] = Field(default_factory=dict)
    executive_summary: Optional[str] = None
    investigation_plan: List[str] = Field(default_factory=list)
    timeline: List[Dict[str, Any]] = Field(default_factory=list)
    observed_evidence: List[Dict[str, Any]] = Field(default_factory=list)
    mitre_techniques: List[Dict[str, Any]] = Field(default_factory=list)
    cve_references: List[Dict[str, Any]] = Field(default_factory=list)
    agent_findings: Dict[str, Any] = Field(default_factory=dict)
    critic_review: Dict[str, Any] = Field(default_factory=dict)
    recommended_actions: List[Dict[str, Any]] = Field(default_factory=list)
    verification_audit: Dict[str, Any] = Field(default_factory=dict)
    error_message: Optional[str] = None
    traces: List[AgentTraceOut] = Field(default_factory=list)
    approvals: List[HumanApprovalOut] = Field(default_factory=list)


class EvaluationStartRequest(BaseModel):
    name: str = Field(default="Comparative Benchmark Run")
    configurations: List[ArchitectureMode] = Field(
        default_factory=lambda: [
            "single_prompt",
            "single_agent",
            "multi_agent_no_critic",
            "multi_agent",
        ]
    )
    scenario_ids: Optional[List[str]] = Field(
        default=None,
        description="Leave empty to run all 15 labeled benchmark scenarios.",
    )


class EvaluationCaseOut(BaseModel):
    id: int
    scenario_id: str
    alert_id: str
    category: str
    configuration: str
    expected_verdict: str
    predicted_verdict: str
    expected_severity: str
    predicted_severity: str
    verdict_correct: bool
    is_false_positive: bool
    severity_exact_match: bool
    severity_within_one: bool
    confidence_score: float
    evidence_quality_score: float
    hallucinated_citations: int
    missed_indicators: int
    unnecessary_escalation: bool
    tool_calls_count: int
    duration_seconds: float
    error_tags: List[str] = Field(default_factory=list)
    investigation_id: Optional[str] = None

    model_config = {"from_attributes": True}


class EvaluationRunOut(BaseModel):
    id: str
    name: str
    status: str
    llm_provider: str
    llm_model: str
    configurations: List[str]
    scenario_ids: List[str]
    total_cases: int
    completed_cases: int
    summary_metrics: Dict[str, Any] = Field(default_factory=dict)
    error_message: Optional[str] = None
    started_at: datetime
    completed_at: Optional[datetime] = None
    case_results: List[EvaluationCaseOut] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class LLMSettingsUpdate(BaseModel):
    llm_provider: Optional[str] = None
    llm_model: Optional[str] = None
    llm_temperature: Optional[float] = None
    api_key: Optional[str] = None
    ollama_base_url: Optional[str] = None
    openai_base_url: Optional[str] = None
    max_critic_loops: Optional[int] = None
    hitl_confidence_threshold: Optional[float] = None
