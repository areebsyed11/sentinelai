"""Automated unit & integration tests for SentinelAI backend components."""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import httpx

BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.agents.graph import build_sentinel_graph
from app.agents.scoring import (
    compute_evidence_quality,
    compute_hybrid_confidence,
    evaluate_hitl_requirement,
    verify_citations,
)
from app.data.seed_data import load_dataset, write_datasets_to_disk
from app.main import app
from app.rag.knowledge_base import get_knowledge_base
from app.tools.context_tools import (
    get_asset_context,
    get_related_past_alerts,
    get_user_context,
)
from app.tools.log_tools import correlate_events_and_build_timeline
from app.tools.threat_intel_tools import (
    lookup_ioc_reputation,
    query_cve_rag,
    query_mitre_attack_rag,
)


def test_datasets_and_all_15_scenarios_correlate_expected_evidence():
    write_datasets_to_disk(force=True)
    scenarios = load_dataset("scenarios")
    assert len(scenarios) == 15

    categories = {s["category"] for s in scenarios}
    assert categories == {
        "brute_force",
        "suspicious_login",
        "phishing",
        "suspicious_powershell",
        "benign_lookalike",
    }

    for sc in scenarios:
        res = correlate_events_and_build_timeline(
            user=sc.get("affected_user"),
            host=sc.get("affected_host"),
            source_ip=sc.get("source_ip"),
            destination_ip=sc.get("destination_ip"),
            indicators=sc.get("indicators", []),
            reference_timestamp=sc["timestamp"],
            window_hours=0.5,
        )
        retrieved = set(res["evidence_ids"])
        expected_set = set(sc["expected_evidence_ids"])
        assert retrieved == expected_set, (
            f"Scenario {sc['scenario_id']} correlation mismatch: expected {expected_set}, got {retrieved}"
        )


def test_context_tools_catch_benign_authorizations():
    # Benign PowerShell maintenance by alex.torres
    u = get_user_context("alex.torres")
    assert u["found"] is True
    assert len(u["profile"]["approved_changes"]) >= 1
    assert u["profile"]["approved_changes"][0]["ticket_id"] == "CHG-2026-4410"

    # Benign travel + split-tunnel VPN by rachel.kim
    u2 = get_user_context("rachel.kim")
    assert u2["found"] is True
    assert len(u2["profile"]["travel_notices"]) >= 1

    # Benign authorized vulnerability scanner by IP
    a = get_asset_context(ip_address="10.10.50.10")
    assert a["found"] is True
    assert any(x["hostname"] == "SCANNER-SEC-01" for x in a["assets"])

    # Past alert lookup
    hist = get_related_past_alerts(username="alex.torres")
    assert hist["count"] >= 1


def test_rag_chromadb_mitre_and_cve_retrieval():
    kb = get_knowledge_base(allow_model_download=False)
    stats = kb.get_stats()
    assert stats["mitre_techniques_count"] >= 20
    assert stats["cve_records_count"] >= 10
    assert stats["total_documents"] == stats["mitre_techniques_count"] + stats["cve_records_count"]

    ps_hits = query_mitre_attack_rag("encoded PowerShell Invoke-WebRequest hidden command", top_k=5)
    assert "T1059.001" in ps_hits["evidence_ids"]

    bf_hits = query_mitre_attack_rag("42 failed VPN login attempts password spray credential stuffing", top_k=5)
    assert any(tid.startswith("T1110") for tid in bf_hits["evidence_ids"])

    cve_hits = query_cve_rag("WinRAR PDF trailing space archive exploit", explicit_cve_ids=["CVE-2023-38831"])
    assert "CVE-2023-38831" in cve_hits["evidence_ids"]

    ioc = lookup_ioc_reputation(["185.220.101.47", "10.10.50.10"])
    reps = {m["indicator"]: m["reputation"] for m in ioc["matches"]}
    assert reps["185.220.101.47"] == "malicious"
    assert reps["10.10.50.10"] == "benign_allowlisted"


def test_citation_verification_scoring_and_hitl_policy():
    audit = verify_citations(
        cited_ids=["AUTH-1001", "NET-2001", "FAKE-9999"],
        retrieved_evidence_ids=["AUTH-1001", "NET-2001", "USR-101"],
    )
    assert audit["verified_citations"] == ["AUTH-1001", "NET-2001"]
    assert audit["hallucinated_citations"] == ["FAKE-9999"]
    assert audit["hallucinated_count"] == 1

    conf, breakdown = compute_hybrid_confidence(
        llm_confidence=0.90,
        retrieved_sources={"logs": 2, "context": 2, "threat_intel": 3},
        citation_audit=verify_citations(["AUTH-1001", "USR-101"], ["AUTH-1001", "USR-101"]),
        critic_review={"evidence_verification_status": "verified", "critic_confidence": 0.92},
        architecture_mode="multi_agent",
    )
    assert 0.85 <= conf <= 0.99
    assert breakdown["critic_verification"] is not None

    req_hitl, reasons = evaluate_hitl_requirement("confirmed_incident", "high", 0.92)
    assert req_hitl is True
    assert len(reasons) >= 1

    req_hitl_low, _ = evaluate_hitl_requirement("false_positive", "low", 0.91)
    assert req_hitl_low is False

    eq_score, _ = compute_evidence_quality(
        citation_audit=verify_citations(["AUTH-1001"], ["AUTH-1001"]),
        timeline=[{"source": "authentication"}],
        observed_evidence=[{"id": "AUTH-1001", "evidence_type": "authentication_log"}],
        recommended_actions=[{"action": "Review"}],
        executive_summary="Detailed factual summary of observed brute force attack evidence.",
        expected_evidence_ids=["AUTH-1001"],
    )
    assert eq_score > 50.0


def test_langgraph_compiles_cleanly():
    graph = build_sentinel_graph()
    node_names = set(graph.get_graph().nodes.keys())
    for expected in (
        "orchestrator_plan",
        "log_analyst",
        "context_agent",
        "threat_intel",
        "critic_agent",
        "reinvestigate",
        "orchestrator_synthesize",
    ):
        assert expected in node_names


def test_fastapi_endpoints_end_to_end():
    from app.api.routes_alerts import create_alert, list_alerts, preview_related_logs
    from app.api.routes_evaluation import list_evaluation_scenarios
    from app.api.routes_system import health_check, search_kb_live, soc_overview_stats
    from app.data.seed_data import seed_alerts_in_db
    from app.database import SessionLocal, init_db
    from app.models import Alert
    from app.schemas import AlertCreate

    init_db()
    db = SessionLocal()
    try:
        seed_alerts_in_db(db, force_reset=False)

        h = health_check()
        assert h["status"] == "ok"
        assert h["live_containment_enabled"] is False

        from app.config import settings

        demo_ids = settings.demo_scenario_ids
        n_visible = len(demo_ids) or 15
        alerts = list_alerts(category=None, status=None, search=None, db=db)
        assert len(alerts) >= n_visible
        benchmark_shown = {a.scenario_id for a in alerts if a.scenario_id}
        if demo_ids:
            assert benchmark_shown == set(demo_ids)

        from app.api.routes_alerts import list_known_entities

        ents = list_known_entities()
        assert any(u["value"] == "rachel.kim" for u in ents["users"])
        assert any(h["value"] == "WKS-FIN-02" for h in ents["hosts"])
        assert any(i["value"] == "185.220.101.47" for i in ents["ips"])

        logs = preview_related_logs("ALT-001", db=db)
        assert set(logs["evidence_ids"]) == {"AUTH-1001", "AUTH-1002", "NET-2001"}

        kb_res = search_kb_live(q="PowerShell LSASS MiniDump", source_type=None, top_k=5)
        assert len(kb_res["results"]) >= 1

        sc = list_evaluation_scenarios(db=db)
        assert len(sc) == n_visible

        ov = soc_overview_stats(db=db)
        assert ov["total_alerts"] >= n_visible

        created = create_alert(
            AlertCreate(
                title="Test Custom Suspicious Login Alert",
                category="suspicious_login",
                source_system="Pytest SIEM",
                initial_severity="medium",
                description="Unusual login detected during automated API test.",
                affected_user="priya.patel",
                affected_host="WKS-DEV-14",
                source_ip="73.162.88.14",
                indicators=["73.162.88.14"],
            ),
            db=db,
        )
        assert created.id.startswith("ALT-USR-")

        # Clean up test alert so seeded queue remains tidy
        obj = db.get(Alert, created.id)
        if obj:
            db.delete(obj)
            db.commit()
    finally:
        db.close()
