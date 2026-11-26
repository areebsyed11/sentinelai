"""Read-only security log search, filtering, correlation, and timeline construction tools."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from app.data.seed_data import load_dataset


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _matches_ci(value: Optional[str], query: Optional[str]) -> bool:
    if not query:
        return True
    if not value:
        return False
    return query.strip().lower() in value.lower()


def _within_window(event_ts: str, reference_ts: Optional[str], hours: float = 12) -> bool:
    if not reference_ts:
        return True
    ref_dt = _parse_iso(reference_ts)
    ev_dt = _parse_iso(event_ts)
    if not ref_dt or not ev_dt:
        return True
    return abs(ref_dt - ev_dt) <= timedelta(hours=hours)


def search_authentication_logs(
    user: Optional[str] = None,
    host: Optional[str] = None,
    source_ip: Optional[str] = None,
    keyword: Optional[str] = None,
    reference_timestamp: Optional[str] = None,
    window_hours: int = 12,
    limit: int = 20,
) -> Dict[str, Any]:
    """Search and filter authentication logs (Windows 4624/4625/4740, VPN, M365)."""
    logs = load_dataset("auth_logs")
    matches = []
    for entry in logs:
        if reference_timestamp and not _within_window(entry["timestamp"], reference_timestamp, window_hours):
            continue
        blob = " ".join(str(v) for v in entry.values())
        if user and not _matches_ci(entry.get("user"), user):
            continue
        if host and not _matches_ci(entry.get("host"), host):
            continue
        if source_ip and not _matches_ci(entry.get("source_ip"), source_ip):
            continue
        if keyword and not _matches_ci(blob, keyword):
            continue
        matches.append(entry)

    matches.sort(key=lambda x: x["timestamp"])
    return {
        "tool": "search_authentication_logs",
        "count": len(matches[:limit]),
        "evidence_ids": [m["event_id"] for m in matches[:limit]],
        "events": matches[:limit],
    }


def search_network_logs(
    user: Optional[str] = None,
    host: Optional[str] = None,
    ip: Optional[str] = None,
    domain: Optional[str] = None,
    keyword: Optional[str] = None,
    reference_timestamp: Optional[str] = None,
    window_hours: int = 12,
    limit: int = 20,
) -> Dict[str, Any]:
    """Search and filter network/firewall/DNS/proxy logs."""
    logs = load_dataset("network_logs")
    matches = []
    for entry in logs:
        if reference_timestamp and not _within_window(entry["timestamp"], reference_timestamp, window_hours):
            continue
        blob = " ".join(str(v) for v in entry.values())
        if user and not _matches_ci(entry.get("user"), user):
            continue
        if host and not _matches_ci(entry.get("host"), host):
            continue
        if ip and not (
            _matches_ci(entry.get("source_ip"), ip)
            or _matches_ci(entry.get("destination_ip"), ip)
        ):
            continue
        if domain and not _matches_ci(entry.get("destination_domain"), domain):
            continue
        if keyword and not _matches_ci(blob, keyword):
            continue
        matches.append(entry)

    matches.sort(key=lambda x: x["timestamp"])
    return {
        "tool": "search_network_logs",
        "count": len(matches[:limit]),
        "evidence_ids": [m["event_id"] for m in matches[:limit]],
        "events": matches[:limit],
    }


def search_endpoint_logs(
    user: Optional[str] = None,
    host: Optional[str] = None,
    process_name: Optional[str] = None,
    keyword: Optional[str] = None,
    reference_timestamp: Optional[str] = None,
    window_hours: int = 12,
    limit: int = 20,
) -> Dict[str, Any]:
    """Search and filter endpoint/Sysmon/PowerShell process creation logs."""
    logs = load_dataset("endpoint_logs")
    matches = []
    for entry in logs:
        if reference_timestamp and not _within_window(entry["timestamp"], reference_timestamp, window_hours):
            continue
        blob = " ".join(str(v) for v in entry.values())
        if user and not _matches_ci(entry.get("user"), user):
            continue
        if host and not _matches_ci(entry.get("host"), host):
            continue
        if process_name and not (
            _matches_ci(entry.get("process_name"), process_name)
            or _matches_ci(entry.get("parent_process"), process_name)
        ):
            continue
        if keyword and not _matches_ci(blob, keyword):
            continue
        matches.append(entry)

    matches.sort(key=lambda x: x["timestamp"])
    return {
        "tool": "search_endpoint_logs",
        "count": len(matches[:limit]),
        "evidence_ids": [m["event_id"] for m in matches[:limit]],
        "events": matches[:limit],
    }


def correlate_events_and_build_timeline(
    user: Optional[str] = None,
    host: Optional[str] = None,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    indicators: Optional[List[str]] = None,
    reference_timestamp: Optional[str] = None,
    window_hours: float = 0.5,
) -> Dict[str, Any]:
    """Correlate auth, network, and endpoint logs around an alert's entities and build a sorted timeline."""
    auth_logs = load_dataset("auth_logs")
    net_logs = load_dataset("network_logs")
    end_logs = load_dataset("endpoint_logs")
    all_logs = auth_logs + net_logs + end_logs

    # Normalize query tokens (avoid double-counting shared gateways or user/host already matched)
    user_q = user.strip().lower() if user and user.strip().lower() not in ("", "unknown", "system") else None
    host_q = host.strip().lower() if host and host.strip().lower() not in ("", "unknown") else None
    ips = {
        ip.strip().lower()
        for ip in [source_ip, destination_ip]
        if ip and ip.strip()
    }
    already_tracked = {t for t in [user_q, host_q, *ips, "vpn-gw-01"] if t}
    extra_tokens = {
        ind.strip().lower()
        for ind in (indicators or [])
        if ind and len(ind.strip()) >= 4 and ind.strip().lower() not in already_tracked
    }

    matched_by_id: Dict[str, Dict[str, Any]] = {}

    for entry in all_logs:
        if reference_timestamp and not _within_window(entry["timestamp"], reference_timestamp, window_hours):
            continue

        score = 0
        reasons: List[str] = []

        e_user = str(entry.get("user", "")).lower()
        e_host = str(entry.get("host", "")).lower()
        e_src = str(entry.get("source_ip", "")).lower()
        e_dst = str(entry.get("destination_ip", "")).lower()
        e_dom = str(entry.get("destination_domain", "")).lower()
        e_blob = " ".join(str(v) for v in entry.values()).lower()

        if user_q and user_q in e_user:
            score += 2
            reasons.append(f"user={user}")
        if host_q and host_q in e_host:
            score += 2
            reasons.append(f"host={host}")
        if ips and (e_src in ips or e_dst in ips):
            score += 3
            reasons.append("ip_match")
        for tok in extra_tokens:
            if tok in e_dom or tok in e_blob:
                score += 1
                if f"indicator={tok}" not in reasons:
                    reasons.append(f"indicator={tok}")

        # Prevent pulling unrelated logs when only a shared gateway like VPN-GW-01 matches
        if host_q == "vpn-gw-01" and score == 2 and reasons == [f"host={host}"]:
            continue

        if score >= 2:
            matched_by_id[entry["event_id"]] = {
                **entry,
                "correlation_reasons": reasons,
                "correlation_score": score,
            }

    correlated = sorted(matched_by_id.values(), key=lambda x: x["timestamp"])

    # Extract observed indicators from correlated events
    observed_ips: set[str] = set()
    observed_domains: set[str] = set()
    observed_processes: set[str] = set()
    observed_cves: set[str] = set()
    observed_users: set[str] = set()
    observed_hosts: set[str] = set()

    cve_re = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

    timeline: List[Dict[str, Any]] = []
    for ev in correlated:
        for ip_field in ("source_ip", "destination_ip"):
            val = ev.get(ip_field)
            if val:
                observed_ips.add(val)
        if ev.get("destination_domain"):
            observed_domains.add(ev["destination_domain"])
        if ev.get("process_name"):
            observed_processes.add(ev["process_name"])
        if ev.get("user"):
            observed_users.add(ev["user"])
        if ev.get("host"):
            observed_hosts.add(ev["host"])
        for cve_match in cve_re.findall(json_blob := str(ev)):
            observed_cves.add(cve_match.upper())

        timeline.append(
            {
                "event_id": ev["event_id"],
                "timestamp": ev["timestamp"],
                "source": ev["log_type"],
                "host": ev.get("host"),
                "user": ev.get("user"),
                "summary": ev.get("details", ""),
                "correlation_reasons": ev.get("correlation_reasons", []),
                "raw": {
                    k: v
                    for k, v in ev.items()
                    if k not in ("correlation_reasons", "correlation_score")
                },
            }
        )

    return {
        "tool": "correlate_events_and_build_timeline",
        "correlated_count": len(correlated),
        "evidence_ids": [ev["event_id"] for ev in correlated],
        "sources_breakdown": {
            "authentication": sum(1 for e in correlated if e["log_type"] == "authentication"),
            "network": sum(1 for e in correlated if e["log_type"] == "network"),
            "endpoint": sum(1 for e in correlated if e["log_type"] == "endpoint"),
        },
        "observed_iocs": {
            "ips": sorted(observed_ips),
            "domains": sorted(observed_domains),
            "processes": sorted(observed_processes),
            "cves_mentioned": sorted(observed_cves),
            "users": sorted(observed_users),
            "hosts": sorted(observed_hosts),
        },
        "timeline": timeline,
    }
