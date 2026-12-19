"""In-memory telemetry lake and context store loaded from ``app/data/dataset``.

Agents never read this module directly: they reach it only through the read-only tools in
``app.tools``. Ground truth is loaded separately (``load_ground_truth``) for the evaluation harness
and is never exposed through any tool.
"""

from __future__ import annotations

import json
import threading
from collections import Counter
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from app.query.hql import compile_query

DATASET_DIR = Path(__file__).resolve().parent / "dataset"

COMPACT_FIELDS = [
    "event_id", "timestamp", "source", "event_code", "event_action", "outcome", "user", "host", "src_ip", "src_geo",
    "dst_ip", "dst_port", "domain", "url", "url_category", "bytes_out", "bytes_in", "logon_type", "auth_method", "mfa",
    "device_id", "device_compliant", "client_app", "risk_type", "process", "parent_process", "command_line",
    "process_signed", "signer", "script_block", "service_name", "image_path", "email_from", "email_subject",
    "attachment", "user_agent", "rule_name", "condition", "forward_to", "move_to_folder", "item_count", "target_user",
    "method", "failure_status", "failure_reason",
]


def parse_ts(ts: str | None) -> Optional[datetime]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _load(name: str) -> Any:
    path = DATASET_DIR / f"{name}.json"
    if not path.exists():
        raise FileNotFoundError(
            f"Dataset file {path} is missing. Run 'python scripts/generate_dataset.py' in the backend folder."
        )
    return json.loads(path.read_text(encoding="utf-8"))


def compact(event: Dict[str, Any], max_len: int = 400) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k in COMPACT_FIELDS:
        if k in event and event[k] not in (None, ""):
            v = event[k]
            if isinstance(v, str) and len(v) > max_len:
                v = v[:max_len] + "...[truncated]"
            out[k] = v
    return out


def ui_event(event: Dict[str, Any], max_len: int = 400) -> Dict[str, Any]:
    """Compact event plus its one-line message, for people (agents get the compact form only, to save tokens)."""
    msg = str(event.get("message", ""))
    return {**compact(event, max_len), "message": msg if len(msg) <= max_len else msg[:max_len] + "…"}


class TelemetryStore:
    def __init__(self) -> None:
        self.events: List[Dict[str, Any]] = sorted(_load("events"), key=lambda e: e["timestamp"])
        self.by_id: Dict[str, Dict[str, Any]] = {e["event_id"]: e for e in self.events}
        self._ts = [parse_ts(e["timestamp"]) for e in self.events]
        self.users: List[Dict[str, Any]] = _load("users")
        self.assets: List[Dict[str, Any]] = _load("assets")
        self.tickets: List[Dict[str, Any]] = _load("tickets")
        self.travel: List[Dict[str, Any]] = _load("travel_notices")
        self.iocs: List[Dict[str, Any]] = _load("ioc_feed")
        self.history: List[Dict[str, Any]] = _load("alert_history")
        self.context_by_id: Dict[str, Dict[str, Any]] = {}
        for u in self.users:
            self.context_by_id[u["user_id"]] = u
        for a in self.assets:
            self.context_by_id[a["asset_id"]] = a
        for t in self.tickets:
            self.context_by_id[t["ticket_id"]] = t
        for t in self.travel:
            self.context_by_id[t["notice_id"]] = t
        for i in self.iocs:
            self.context_by_id[i["ioc_id"]] = i
        for h in self.history:
            self.context_by_id[h["history_id"]] = h

    # -- events -------------------------------------------------------------------------------
    def _in_window(self, idx: int, start: Optional[datetime], end: Optional[datetime]) -> bool:
        ts = self._ts[idx]
        if start and ts < start:
            return False
        if end and ts > end:
            return False
        return True

    def search(self, query: str, start: Optional[str] = None, end: Optional[str] = None,
               limit: int = 25, newest_first: bool = False) -> Dict[str, Any]:
        pred = compile_query(query)
        s, e = parse_ts(start), parse_ts(end)
        hits = [ev for i, ev in enumerate(self.events) if self._in_window(i, s, e) and pred(ev)]
        total = len(hits)
        if newest_first:
            hits = hits[::-1]
        return {"total": total, "events": hits[: max(1, min(limit, 200))]}

    def aggregate(self, query: str, group_by: List[str], start: Optional[str] = None, end: Optional[str] = None,
                  top: int = 15) -> Dict[str, Any]:
        pred = compile_query(query)
        s, e = parse_ts(start), parse_ts(end)
        counts: Counter = Counter()
        first: Dict[tuple, str] = {}
        last: Dict[tuple, str] = {}
        total = 0
        for i, ev in enumerate(self.events):
            if not self._in_window(i, s, e) or not pred(ev):
                continue
            total += 1
            key = tuple(str(ev.get(f, "-")) for f in group_by)
            counts[key] += 1
            first.setdefault(key, ev["timestamp"])
            last[key] = ev["timestamp"]
        buckets = [
            {**dict(zip(group_by, k)), "count": c, "first_seen": first[k], "last_seen": last[k]}
            for k, c in counts.most_common(top)
        ]
        return {"total_matching": total, "distinct_groups": len(counts), "buckets": buckets}

    def get_events(self, ids: Iterable[str]) -> List[Dict[str, Any]]:
        return [self.by_id[i] for i in ids if i in self.by_id]

    def timeline(self, entities: List[str], start: Optional[str], end: Optional[str], limit: int = 60) -> List[Dict[str, Any]]:
        ents = {x.lower() for x in entities if x}
        s, e = parse_ts(start), parse_ts(end)
        out = []
        for i, ev in enumerate(self.events):
            if not self._in_window(i, s, e):
                continue
            vals = {str(ev.get(k, "")).lower() for k in ("user", "host", "src_ip", "dst_ip", "domain", "target_user")}
            if ents & vals:
                out.append(ev)
        return out[:limit]

    # -- context ------------------------------------------------------------------------------
    def user(self, name: str) -> Optional[Dict[str, Any]]:
        q = name.strip().lower()
        for u in self.users:
            if u["username"].lower() == q or u["full_name"].lower() == q:
                return u
        return None

    def asset(self, host_or_ip: str) -> Optional[Dict[str, Any]]:
        q = host_or_ip.strip().lower()
        for a in self.assets:
            if a["hostname"].lower() == q or a["ip"] == q:
                return a
        return None

    def find_tickets(self, terms: List[str], start: Optional[str] = None, end: Optional[str] = None) -> List[Dict[str, Any]]:
        terms_l = [t.lower() for t in terms if t]
        s, e = parse_ts(start), parse_ts(end)
        out = []
        for t in self.tickets:
            blob = json.dumps(t).lower()
            if terms_l and not any(term in blob for term in terms_l):
                continue
            ws, we = parse_ts(t.get("window_start")), parse_ts(t.get("window_end"))
            if s and we and we < s - timedelta(days=1):
                continue
            if e and ws and ws > e + timedelta(days=1):
                continue
            out.append(t)
        return out

    def travel_for(self, username: str) -> List[Dict[str, Any]]:
        return [t for t in self.travel if t["username"].lower() == username.strip().lower()]

    def ioc(self, indicator: str) -> Optional[Dict[str, Any]]:
        q = indicator.strip().lower()
        for i in self.iocs:
            ind = i["indicator"].lower()
            if ind == q or (i["type"] == "domain" and (q.endswith("." + ind) or q == ind)):
                return i
        return None

    def history_for(self, entity: str) -> List[Dict[str, Any]]:
        q = entity.strip().lower()
        return [h for h in self.history
                if q in [x.lower() for x in h.get("users", []) + h.get("hosts", []) + h.get("ips", [])]]


_store: Optional[TelemetryStore] = None
_lock = threading.Lock()


def get_store() -> TelemetryStore:
    global _store
    with _lock:
        if _store is None:
            _store = TelemetryStore()
        return _store


def reload_store() -> TelemetryStore:
    global _store
    with _lock:
        _store = TelemetryStore()
        return _store


@lru_cache(maxsize=1)
def load_ground_truth() -> Dict[str, Any]:
    gt = _load("ground_truth")
    gt["by_id"] = {s["scenario_id"]: s for s in gt["scenarios"]}
    return gt
