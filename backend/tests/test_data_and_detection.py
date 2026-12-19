"""Dataset invariants, HQL and the Sigma detection layer."""

from __future__ import annotations

import ipaddress
import json
from collections import Counter

import pytest

from app.data.store import get_store, load_ground_truth
from app.detection.sigma import get_engine, group_detections
from app.query.hql import HQLError, compile_query

LABEL_WORDS = ("scenario", "malicious", "benign", "ground_truth", "label", "attack_phase")


def test_events_carry_no_labels():
    for ev in get_store().events:
        keys = " ".join(ev).lower()
        assert not any(w in keys for w in LABEL_WORDS), ev["event_id"]


def test_ground_truth_references_real_records():
    from app.rag.knowledge_base import get_kb

    store, gt, kb = get_store(), load_ground_truth(), get_kb()
    for s in gt["scenarios"]:
        for group in s["key_evidence"]:
            for rid in group:
                assert rid in store.by_id or rid in store.context_by_id or kb.get(rid), (s["scenario_id"], rid)
        assert s["split"] in ("dev", "test")


def test_external_ips_use_documentation_ranges():
    allowed = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                                                 "127.0.0.0/8")]
    for ev in get_store().events:
        for f in ("src_ip", "dst_ip"):
            v = ev.get(f)
            if v and v != "-":
                ip = ipaddress.ip_address(v)
                assert any(ip in n for n in allowed), (ev["event_id"], v)


def test_splits_are_balanced_and_disjoint():
    gt = load_ground_truth()["scenarios"]
    by_split = Counter(s["split"] for s in gt)
    assert by_split["dev"] >= 15 and by_split["test"] >= 15
    assert {s["expected_verdict"] for s in gt if s["split"] == "test"} == {"confirmed_incident", "suspicious", "false_positive"}


def test_generator_is_deterministic():
    from app.data.generator import generate

    a, b = generate(seed=7), generate(seed=7)
    assert json.dumps(a["events"][:200], sort_keys=True) == json.dumps(b["events"][:200], sort_keys=True)


@pytest.mark.parametrize("query,expect", [
    ("source:auth AND outcome:failure", lambda e: e["source"] == "auth" and e.get("outcome") == "failure"),
    ("user:sarah.*", lambda e: str(e.get("user", "")).startswith("sarah.")),
    ("bytes_out:>100000000", lambda e: (e.get("bytes_out") or 0) > 100000000),
    ("NOT source:network", lambda e: e["source"] != "network"),
])
def test_hql_matches_python_filter(query, expect):
    pred = compile_query(query)
    for ev in get_store().events:
        assert pred(ev) == bool(expect(ev)), (query, ev["event_id"])


def test_hql_time_comparison_and_errors():
    store = get_store()
    res = store.search("timestamp:>=2026-12-06T00:00:00Z", limit=200)
    assert res["total"] > 0 and all(e["timestamp"] >= "2026-12-06" for e in res["events"])
    with pytest.raises(HQLError):
        compile_query("no_such_field:1")
    with pytest.raises(HQLError):
        compile_query("source:auth AND (")


def test_detection_raises_one_alert_per_scenario():
    store, gt = get_store(), load_ground_truth()
    groups = group_detections(get_engine().run(store.events))
    assert len(groups) == len(gt["scenarios"])
    seen = Counter()
    for g in groups:
        sids = {gt["event_scenario"].get(e) for e in g.event_ids()} - {None}
        assert len(sids) == 1, f"alert mixes scenarios {sids}"
        seen[sids.pop()] += 1
    assert all(v == 1 for v in seen.values())


def test_alerts_in_db_hide_labels(db):
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as c:
        data = c.get("/api/alerts").json()
        assert data["total"] == 47
        assert "scenario_id" not in json.dumps(data)


def test_timestamps_round_trip_as_aware_utc(db):
    """SQLite drops offsets; the API must still emit UTC timestamps the browser cannot misread as local."""
    from app.models import Investigation

    inv = Investigation(id="INV-TZTEST", alert_id="ALR-0001", pipeline="single_prompt", status="failed",
                        primary_model="groq:openai/gpt-oss-20b")
    db.add(inv)
    db.commit()
    db.expire_all()
    back = db.get(Investigation, "INV-TZTEST")
    assert back.created_at.tzinfo is not None and back.created_at.utcoffset().total_seconds() == 0
    assert back.created_at.isoformat().endswith("+00:00")
    db.delete(back)
    db.commit()
