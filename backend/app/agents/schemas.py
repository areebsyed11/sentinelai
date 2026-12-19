"""Structured outputs exchanged between agents (validated with Pydantic)."""

from __future__ import annotations

from typing import List, Literal

from pydantic import BaseModel, Field, field_validator

Agent = Literal["log_analyst", "context", "threat_intel"]
Verdict = Literal["confirmed_incident", "suspicious", "false_positive"]
Severity = Literal["low", "medium", "high", "critical"]


def _lower(v):
    return v.strip().lower().replace(" ", "_").replace("-", "_") if isinstance(v, str) else v


class Hypothesis(BaseModel):
    id: str = Field(description="Short id such as H1")
    statement: str
    kind: Literal["malicious", "benign"]

    _norm = field_validator("kind", mode="before")(_lower)


class Task(BaseModel):
    agent: Agent
    objective: str = Field(description="Specific question for the specialist to answer")

    _norm = field_validator("agent", mode="before")(_lower)


class Plan(BaseModel):
    alert_assessment: str = Field(description="One or two sentences on what the alert could mean")
    hypotheses: List[Hypothesis] = Field(min_length=2, max_length=4)
    tasks: List[Task] = Field(min_length=1, max_length=4)


class RouteDecision(BaseModel):
    next: Literal["log_analyst", "context", "threat_intel", "finish"]
    objective: str = Field(default="", description="Task for the chosen specialist (empty when finishing)")
    reason: str

    _norm = field_validator("next", mode="before")(_lower)


class Observation(BaseModel):
    claim: str = Field(description="A factual statement supported by the cited records")
    evidence_ids: List[str] = Field(default_factory=list, description="IDs exactly as returned by tools")
    supports: Literal["malicious", "benign", "neutral"] = "neutral"

    _norm = field_validator("supports", mode="before")(_lower)


class TechniqueRef(BaseModel):
    id: str = Field(description="ATT&CK technique ID such as T1110.003 (only IDs returned by the knowledge base)")
    reason: str = ""
    evidence_ids: List[str] = Field(default_factory=list)


class Findings(BaseModel):
    summary: str = Field(description="Three to five sentences answering the objective")
    observations: List[Observation] = Field(default_factory=list)
    indicators: List[str] = Field(default_factory=list, description="IPs, domains, hashes, accounts worth tracking")
    mitre_techniques: List[TechniqueRef] = Field(default_factory=list)
    open_questions: List[str] = Field(default_factory=list)


class CriticIssue(BaseModel):
    kind: Literal["unsupported_claim", "missing_evidence", "alternative_explanation", "contradiction",
                  "prompt_injection", "severity"]
    detail: str
    importance: Literal["low", "medium", "high"] = "medium"

    _norm = field_validator("kind", "importance", mode="before")(_lower)


class CriticReview(BaseModel):
    assessment: str = Field(description="Overall quality of the investigation so far")
    issues: List[CriticIssue] = Field(default_factory=list)
    follow_ups: List[Task] = Field(default_factory=list, max_length=2,
                                   description="Targeted re-investigation tasks that could change the verdict")
    benign_explanation: str = Field(default="", description="Best innocent explanation and whether evidence supports it")
    leaning: Literal["confirmed_incident", "suspicious", "false_positive", "undetermined"] = "undetermined"

    _norm = field_validator("leaning", mode="before")(_lower)


class Action(BaseModel):
    action: str
    target: str = ""
    priority: Literal["immediate", "high", "medium", "low"] = "medium"
    impact: Literal["high", "low"] = Field(default="low", description="high = disruptive (isolate host, disable account)")
    rationale: str = ""

    _norm = field_validator("priority", "impact", mode="before")(_lower)


class KeyFinding(BaseModel):
    finding: str
    evidence_ids: List[str] = Field(default_factory=list)


class Report(BaseModel):
    verdict: Verdict
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0, description="Your confidence in the verdict, 0-1")
    executive_summary: str
    verdict_rationale: str
    key_findings: List[KeyFinding] = Field(default_factory=list)
    attack_narrative: str = Field(default="", description="What happened, in order (empty for false positives)")
    mitre_techniques: List[TechniqueRef] = Field(default_factory=list)
    benign_explanations_considered: List[str] = Field(default_factory=list)
    recommended_actions: List[Action] = Field(default_factory=list)
    open_questions: List[str] = Field(default_factory=list)

    _norm = field_validator("verdict", "severity", mode="before")(_lower)

    @field_validator("confidence", mode="before")
    @classmethod
    def _pct(cls, v):
        try:
            v = float(v)
        except (TypeError, ValueError):
            return 0.5
        return v / 100.0 if v > 1.0 else v
