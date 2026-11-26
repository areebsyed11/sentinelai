"""Deterministic citation verification, hybrid confidence scoring, evidence quality, and HITL trigger engine."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from app.config import settings

VALID_VERDICTS = {"false_positive", "suspicious", "confirmed_incident"}
VALID_SEVERITIES = {"low", "medium", "high", "critical"}
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def normalize_verdict(raw: Optional[str]) -> str:
    val = str(raw or "").strip().lower().replace(" ", "_").replace("-", "_")
    if val in VALID_VERDICTS:
        return val
    if "false" in val or "benign" in val:
        return "false_positive"
    if "confirm" in val or "incident" in val or "malicious" in val or "true" in val:
        return "confirmed_incident"
    return "suspicious"


def normalize_severity(raw: Optional[str]) -> str:
    val = str(raw or "").strip().lower()
    if val in VALID_SEVERITIES:
        return val
    if "crit" in val:
        return "critical"
    if "high" in val:
        return "high"
    if "low" in val or "info" in val:
        return "low"
    return "medium"


def verify_citations(
    cited_ids: List[str],
    retrieved_evidence_ids: List[str],
) -> Dict[str, Any]:
    """Deterministically verify every cited evidence ID against actually retrieved tool evidence."""
    valid_pool = {eid.strip().upper() for eid in retrieved_evidence_ids if eid and str(eid).strip()}
    cleaned_cited = []
    seen = set()
    for cid in cited_ids or []:
        norm = str(cid).strip().upper()
        if norm and norm not in seen:
            seen.add(norm)
            cleaned_cited.append(norm)

    verified = [c for c in cleaned_cited if c in valid_pool]
    hallucinated = [c for c in cleaned_cited if c not in valid_pool]

    citation_validity_rate = (
        round(len(verified) / len(cleaned_cited), 4) if cleaned_cited else (1.0 if not valid_pool else 0.0)
    )

    return {
        "total_cited": len(cleaned_cited),
        "verified_citations": verified,
        "hallucinated_citations": hallucinated,
        "hallucinated_count": len(hallucinated),
        "citation_validity_rate": citation_validity_rate,
        "retrieved_pool_size": len(valid_pool),
    }


def compute_hybrid_confidence(
    llm_confidence: float,
    retrieved_sources: Dict[str, int],
    citation_audit: Dict[str, Any],
    critic_review: Optional[Dict[str, Any]] = None,
    architecture_mode: str = "multi_agent",
) -> Tuple[float, Dict[str, Any]]:
    """Compute a transparent, explainable hybrid confidence score (0.0 - 1.0)."""
    llm_c = max(0.1, min(1.0, float(llm_confidence or 0.6)))

    # 1. Evidence breadth score (logs + context + threat intel)
    has_logs = 1.0 if retrieved_sources.get("logs", 0) > 0 else 0.0
    has_ctx = 1.0 if retrieved_sources.get("context", 0) > 0 else 0.0
    has_ti = 1.0 if retrieved_sources.get("threat_intel", 0) > 0 else 0.0
    evidence_coverage = round((0.45 * has_logs) + (0.30 * has_ctx) + (0.25 * has_ti), 3)

    # 2. Citation grounding score
    if citation_audit["total_cited"] == 0:
        citation_grounding = 0.25 if architecture_mode == "single_prompt" else 0.40
    else:
        citation_grounding = float(citation_audit["citation_validity_rate"])
        if citation_audit["hallucinated_count"] > 0:
            citation_grounding = max(0.0, citation_grounding - 0.15 * citation_audit["hallucinated_count"])

    # 3. Critic verification factor
    if critic_review and architecture_mode == "multi_agent":
        status = critic_review.get("evidence_verification_status", "verified")
        critic_conf = max(0.2, min(1.0, float(critic_review.get("critic_confidence", 0.8))))
        status_bonus = {"verified": 1.0, "minor_gaps": 0.82, "major_gaps": 0.55}.get(status, 0.8)
        critic_score = round(0.5 * critic_conf + 0.5 * status_bonus, 3)
        final = (
            0.35 * llm_c
            + 0.25 * evidence_coverage
            + 0.20 * citation_grounding
            + 0.20 * critic_score
        )
    elif architecture_mode == "single_prompt":
        critic_score = None
        # Penalize ungrounded single-prompt confidence slightly for realism & calibration
        final = 0.55 * llm_c + 0.25 * evidence_coverage + 0.20 * citation_grounding
    else:
        critic_score = None
        final = 0.45 * llm_c + 0.30 * evidence_coverage + 0.25 * citation_grounding

    final_rounded = round(max(0.05, min(0.99, final)), 3)
    breakdown = {
        "llm_self_confidence": round(llm_c, 3),
        "evidence_coverage": evidence_coverage,
        "citation_grounding": round(citation_grounding, 3),
        "critic_verification": critic_score,
        "final_confidence": final_rounded,
    }
    return final_rounded, breakdown


def compute_evidence_quality(
    citation_audit: Dict[str, Any],
    timeline: List[Dict[str, Any]],
    observed_evidence: List[Dict[str, Any]],
    recommended_actions: List[Dict[str, Any]],
    executive_summary: str,
    expected_evidence_ids: Optional[List[str]] = None,
) -> Tuple[float, Dict[str, Any]]:
    """Compute an objective, reproducible Evidence & Report Quality score (0.0 - 100.0)."""
    # 1. Grounded citation score (0 - 35 pts)
    if citation_audit["total_cited"] > 0:
        citation_pts = 35.0 * float(citation_audit["citation_validity_rate"])
        citation_pts = max(0.0, citation_pts - (8.0 * citation_audit["hallucinated_count"]))
    else:
        citation_pts = 0.0

    # 2. Timeline & multi-source correlation score (0 - 25 pts)
    if timeline:
        sources = {item.get("source") for item in timeline if item.get("source")}
        timeline_pts = min(25.0, 13.0 + 4.0 * len(sources) + min(4, len(timeline)))
    else:
        timeline_pts = 0.0

    # 3. Observed evidence diversity (logs + context + TI) (0 - 20 pts)
    ev_types = {e.get("evidence_type") for e in observed_evidence if e.get("evidence_type")}
    diversity_pts = min(20.0, len(ev_types) * 5.0)

    # 4. Report structure completeness (0 - 20 pts)
    struct_pts = 0.0
    if executive_summary and len(executive_summary.strip()) >= 40:
        struct_pts += 10.0
    if recommended_actions and len(recommended_actions) >= 1:
        struct_pts += 10.0

    total = round(min(100.0, citation_pts + timeline_pts + diversity_pts + struct_pts), 1)

    # Optional ground-truth indicator recall (used during evaluation runs)
    missed_indicators = 0
    indicator_recall = None
    if expected_evidence_ids:
        retrieved_plus_cited = {
            str(e.get("id", "")).upper() for e in observed_evidence
        } | set(citation_audit.get("verified_citations", []))
        expected_upper = [eid.upper() for eid in expected_evidence_ids]
        found_expected = [eid for eid in expected_upper if eid in retrieved_plus_cited]
        missed_indicators = len(expected_upper) - len(found_expected)
        indicator_recall = round(len(found_expected) / len(expected_upper), 3) if expected_upper else 1.0
        # Blend recall into evaluation quality so missed critical log chains show clearly
        total = round(0.75 * total + 0.25 * (indicator_recall * 100.0), 1)

    audit = {
        "evidence_quality_score": total,
        "citation_points": round(citation_pts, 1),
        "timeline_points": round(timeline_pts, 1),
        "diversity_points": round(diversity_pts, 1),
        "structure_points": round(struct_pts, 1),
        "missed_indicators": missed_indicators,
        "indicator_recall": indicator_recall,
    }
    return total, audit


def evaluate_hitl_requirement(
    verdict: str,
    severity: str,
    confidence_score: float,
    critic_review: Optional[Dict[str, Any]] = None,
    citation_audit: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, List[str]]:
    """Determine if Human-in-the-Loop approval is required before high-impact recommendations."""
    reasons: List[str] = []

    if severity in ("high", "critical"):
        reasons.append(f"Severity classified as {severity.upper()} (mandatory human oversight policy).")

    if confidence_score < settings.hitl_confidence_threshold:
        reasons.append(
            f"Confidence score ({confidence_score:.0%}) is below threshold ({settings.hitl_confidence_threshold:.0%})."
        )

    if verdict == "suspicious":
        reasons.append("Verdict is SUSPICIOUS (uncertain outcome requires analyst confirmation).")

    if critic_review and critic_review.get("evidence_verification_status") == "major_gaps":
        reasons.append("Critic Agent flagged major unresolved evidence gaps.")

    if citation_audit and citation_audit.get("hallucinated_count", 0) > 0:
        reasons.append(
            f"Automated verifier detected {citation_audit['hallucinated_count']} unsupported citation(s)."
        )

    return len(reasons) > 0, reasons
