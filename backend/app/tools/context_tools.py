"""Read-only User, Asset, Baseline, and Historical Alert context retrieval tools."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.data.seed_data import load_dataset


def get_user_context(username: Optional[str]) -> Dict[str, Any]:
    """Retrieve simulated user profile, role, normal activity baseline, approved changes, and travel notices."""
    if not username or not username.strip():
        return {
            "tool": "get_user_context",
            "found": False,
            "evidence_ids": [],
            "profile": None,
            "message": "No username provided.",
        }

    users = load_dataset("users")
    q = username.strip().lower()
    for u in users:
        if u["username"].lower() == q or q in u["full_name"].lower():
            return {
                "tool": "get_user_context",
                "found": True,
                "evidence_ids": [u["user_id"]],
                "profile": u,
            }

    return {
        "tool": "get_user_context",
        "found": False,
        "evidence_ids": [],
        "profile": None,
        "message": f"User '{username}' not found in simulated corporate directory (may be built-in OS account like SYSTEM).",
    }


def get_asset_context(
    hostname: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> Dict[str, Any]:
    """Retrieve simulated asset profile, criticality tier, owner, known CVEs, and authorized scanner/server roles."""
    assets = load_dataset("assets")
    h_q = hostname.strip().lower() if hostname else ""
    ip_q = ip_address.strip().lower() if ip_address else ""

    matches: List[Dict[str, Any]] = []
    for a in assets:
        if (h_q and a["hostname"].lower() == h_q) or (ip_q and a["ip_address"].lower() == ip_q):
            matches.append(a)

    return {
        "tool": "get_asset_context",
        "found": len(matches) > 0,
        "count": len(matches),
        "evidence_ids": [m["asset_id"] for m in matches],
        "assets": matches,
    }


def get_related_past_alerts(
    username: Optional[str] = None,
    hostname: Optional[str] = None,
    source_ip: Optional[str] = None,
) -> Dict[str, Any]:
    """Retrieve related historical alerts and prior triage resolutions."""
    past = load_dataset("past_alerts")
    u_q = username.strip().lower() if username else ""
    h_q = hostname.strip().lower() if hostname else ""
    ip_q = source_ip.strip().lower() if source_ip else ""

    matches: List[Dict[str, Any]] = []
    for item in past:
        if (
            (u_q and item.get("affected_user", "").lower() == u_q)
            or (h_q and item.get("affected_host", "").lower() == h_q)
            or (ip_q and item.get("source_ip", "").lower() == ip_q)
        ):
            matches.append(item)

    return {
        "tool": "get_related_past_alerts",
        "count": len(matches),
        "evidence_ids": [m["history_id"] for m in matches],
        "historical_alerts": matches,
    }
