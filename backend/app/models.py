"""SQLAlchemy ORM models for alerts, investigations, agent traces, approvals, and evaluations."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    scenario_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_system: Mapped[str] = mapped_column(String(128), nullable=False)
    initial_severity: Mapped[str] = mapped_column(String(32), nullable=False, default="medium")
    description: Mapped[str] = mapped_column(Text, nullable=False)
    timestamp: Mapped[str] = mapped_column(String(64), nullable=False)

    # Entities associated with the alert (used by agents as starting leads)
    affected_user: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    affected_host: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    source_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    destination_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    indicators: Mapped[List[str]] = mapped_column(JSON, default=list)
    raw_alert_payload: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)

    # Optional ground truth (only populated for benchmark scenarios; NEVER shown to agents!)
    is_benchmark_scenario: Mapped[bool] = mapped_column(Boolean, default=False)
    expected_verdict: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    expected_severity: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    expected_mitre_ids: Mapped[List[str]] = mapped_column(JSON, default=list)
    expected_evidence_ids: Mapped[List[str]] = mapped_column(JSON, default=list)

    status: Mapped[str] = mapped_column(String(32), default="open", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    investigations: Mapped[List["Investigation"]] = relationship(
        back_populates="alert", cascade="all, delete-orphan"
    )


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    alert_id: Mapped[str] = mapped_column(String(64), ForeignKey("alerts.id"), index=True)
    architecture_mode: Mapped[str] = mapped_column(
        String(64), default="multi_agent", index=True
    )  # multi_agent | multi_agent_no_critic | single_agent | single_prompt
    llm_provider: Mapped[str] = mapped_column(String(64), default="groq")
    llm_model: Mapped[str] = mapped_column(String(128), default="llama-3.3-70b-versatile")
    status: Mapped[str] = mapped_column(
        String(32), default="running", index=True
    )  # running | awaiting_approval | completed | failed

    # Final classification & scores
    verdict: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    severity: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    confidence_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    confidence_breakdown: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    evidence_quality_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    # Human-in-the-loop tracking
    requires_human_approval: Mapped[bool] = mapped_column(Boolean, default=False)
    approval_reasons: Mapped[List[str]] = mapped_column(JSON, default=list)
    approval_status: Mapped[str] = mapped_column(
        String(32), default="not_required"
    )  # not_required | pending | approved | modified | rejected

    # Structured investigation outputs (clearly separating Observed Evidence from AI Reasoning)
    executive_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    investigation_plan: Mapped[List[str]] = mapped_column(JSON, default=list)
    timeline: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    observed_evidence: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    mitre_techniques: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    cve_references: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    agent_findings: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    critic_review: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    recommended_actions: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    verification_audit: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)

    # Telemetry
    tool_calls_count: Mapped[int] = mapped_column(Integer, default=0)
    critic_loops_used: Mapped[int] = mapped_column(Integer, default=0)
    duration_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    alert: Mapped["Alert"] = relationship(back_populates="investigations")
    traces: Mapped[List["AgentTrace"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan", order_by="AgentTrace.step_order"
    )
    approvals: Mapped[List["HumanApproval"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan"
    )


class AgentTrace(Base):
    __tablename__ = "agent_traces"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("investigations.id"), index=True
    )
    step_order: Mapped[int] = mapped_column(Integer, nullable=False)
    agent_name: Mapped[str] = mapped_column(String(64), nullable=False)
    action_type: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # plan | tool_call | analysis | critique | reinvestigate | synthesize
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    tool_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    tool_input: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    tool_output_preview: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    evidence_ids: Mapped[List[str]] = mapped_column(JSON, default=list)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    investigation: Mapped["Investigation"] = relationship(back_populates="traces")


class HumanApproval(Base):
    __tablename__ = "human_approvals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("investigations.id"), index=True
    )
    reviewer_name: Mapped[str] = mapped_column(String(128), nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False)  # approved | modified | rejected
    override_verdict: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    override_severity: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    approved_actions: Mapped[List[str]] = mapped_column(JSON, default=list)
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    investigation: Mapped["Investigation"] = relationship(back_populates="approvals")


class EvaluationRun(Base):
    __tablename__ = "evaluation_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="running")  # running | completed | failed
    llm_provider: Mapped[str] = mapped_column(String(64), nullable=False)
    llm_model: Mapped[str] = mapped_column(String(128), nullable=False)
    configurations: Mapped[List[str]] = mapped_column(JSON, default=list)
    scenario_ids: Mapped[List[str]] = mapped_column(JSON, default=list)
    total_cases: Mapped[int] = mapped_column(Integer, default=0)
    completed_cases: Mapped[int] = mapped_column(Integer, default=0)
    summary_metrics: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    case_results: Mapped[List["EvaluationCaseResult"]] = relationship(
        back_populates="evaluation_run", cascade="all, delete-orphan"
    )


class EvaluationCaseResult(Base):
    __tablename__ = "evaluation_case_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evaluation_run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("evaluation_runs.id"), index=True
    )
    scenario_id: Mapped[str] = mapped_column(String(64), nullable=False)
    alert_id: Mapped[str] = mapped_column(String(64), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    configuration: Mapped[str] = mapped_column(String(64), nullable=False)

    expected_verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    predicted_verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    expected_severity: Mapped[str] = mapped_column(String(32), nullable=False)
    predicted_severity: Mapped[str] = mapped_column(String(32), nullable=False)

    verdict_correct: Mapped[bool] = mapped_column(Boolean, default=False)
    is_false_positive: Mapped[bool] = mapped_column(Boolean, default=False)
    severity_exact_match: Mapped[bool] = mapped_column(Boolean, default=False)
    severity_within_one: Mapped[bool] = mapped_column(Boolean, default=False)

    confidence_score: Mapped[float] = mapped_column(Float, default=0.0)
    evidence_quality_score: Mapped[float] = mapped_column(Float, default=0.0)
    hallucinated_citations: Mapped[int] = mapped_column(Integer, default=0)
    missed_indicators: Mapped[int] = mapped_column(Integer, default=0)
    unnecessary_escalation: Mapped[bool] = mapped_column(Boolean, default=False)
    tool_calls_count: Mapped[int] = mapped_column(Integer, default=0)
    duration_seconds: Mapped[float] = mapped_column(Float, default=0.0)

    error_tags: Mapped[List[str]] = mapped_column(JSON, default=list)
    investigation_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    details: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)

    evaluation_run: Mapped["EvaluationRun"] = relationship(back_populates="case_results")
