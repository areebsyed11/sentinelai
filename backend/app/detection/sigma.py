"""A compact Sigma rule engine (base rules + correlation rules) over the normalised telemetry lake.

Supported Sigma features
------------------------
* ``logsource.category`` mapped onto the lake's ``source`` / ``event_action`` fields.
* Selections as maps (AND of fields), lists of maps (OR) and keyword lists.
* Field modifiers: ``contains``, ``startswith``, ``endswith``, ``re``, ``all``, ``gt``, ``gte``, ``lt``,
  ``lte``, ``cidr``, ``exists``. Value lists are OR unless ``|all`` is used.
* Conditions with ``and`` / ``or`` / ``not`` / parentheses, ``1 of selection_*``, ``all of them``.
* Sigma correlation rules (``correlation.type: event_count | value_count``) with ``group-by``,
  ``timespan`` and ``condition`` (gte/gt/lte/lt/eq). Base rules referenced by a correlation with
  ``generate: false`` (the default) only feed the correlation and do not raise alerts themselves.

Detections are then grouped into alerts by shared entities (user, host, IP) close in time, the way a
SIEM correlates several signals into one incident.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

import yaml

from app.data.store import parse_ts

RULES_DIR = Path(__file__).resolve().parent / "rules"

LOGSOURCE_MAP: Dict[str, Dict[str, List[str]]] = {
    "authentication": {"source": ["auth", "idp"]},
    "process_creation": {"source": ["endpoint"], "event_action": ["process-start"]},
    "ps_script": {"source": ["endpoint"], "event_action": ["script-block"]},
    "service_install": {"source": ["endpoint"], "event_action": ["service-install"]},
    "network_connection": {"source": ["network"]},
    "proxy": {"source": ["network"]},
    "cloud_identity": {"source": ["idp"]},
    "cloud_audit": {"source": ["cloud"]},
    "email": {"source": ["email"]},
}

LEVEL_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
NON_GROUPING_HOSTS = {"VPN-GW-01", "ENTRA-ID", "M365", "MAIL-GW"}
NON_GROUPING_USERS = {"SYSTEM", "-", "N/A"}
NON_GROUPING_IPS = {"127.0.0.1", "10.20.0.5", "203.0.113.10", "203.0.113.25", "203.0.113.40"}


class SigmaError(ValueError):
    pass


def _parse_timespan(ts: str) -> timedelta:
    m = re.fullmatch(r"(\d+)\s*([smhd])", str(ts).strip())
    if not m:
        raise SigmaError(f"Bad timespan {ts!r}")
    n, unit = int(m.group(1)), m.group(2)
    return {"s": timedelta(seconds=n), "m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]


def _txt(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _value_test(modifiers: List[str], expected: Any) -> Callable[[Any], bool]:
    mods = [m.lower() for m in modifiers]
    if "exists" in mods:
        want = bool(expected)
        return lambda v: (v is not None and v != "") == want
    if expected is None:
        return lambda v: v is None or v == ""
    exp = str(expected) if not isinstance(expected, bool) else ("true" if expected else "false")
    if any(m in mods for m in ("gt", "gte", "lt", "lte")):
        num = float(expected)
        op = next(m for m in mods if m in ("gt", "gte", "lt", "lte"))

        def num_test(v: Any) -> bool:
            try:
                x = float(v)
            except (TypeError, ValueError):
                return False
            return {"gt": x > num, "gte": x >= num, "lt": x < num, "lte": x <= num}[op]

        return num_test
    if "cidr" in mods:
        net = ipaddress.ip_network(exp, strict=False)

        def cidr_test(v: Any) -> bool:
            try:
                return ipaddress.ip_address(str(v)) in net
            except ValueError:
                return False

        return cidr_test
    if "re" in mods:
        rx = re.compile(exp, re.IGNORECASE)
        return lambda v: v is not None and bool(rx.search(_txt(v)))
    low = exp.lower()
    if "contains" in mods:
        return lambda v: v is not None and low in _txt(v).lower()
    if "startswith" in mods:
        return lambda v: v is not None and _txt(v).lower().startswith(low)
    if "endswith" in mods:
        return lambda v: v is not None and _txt(v).lower().endswith(low)
    if "*" in low or "?" in low:
        return lambda v: v is not None and fnmatch.fnmatchcase(_txt(v).lower(), low)
    return lambda v: v is not None and _txt(v).lower() == low


def _compile_map(sel: Dict[str, Any]) -> Callable[[Dict[str, Any]], bool]:
    tests: List[Callable[[Dict[str, Any]], bool]] = []
    for key, expected in sel.items():
        parts = str(key).split("|")
        fname, mods = parts[0], parts[1:]
        values = expected if isinstance(expected, list) else [expected]
        value_tests = [_value_test(mods, x) for x in values]
        match_all = "all" in [m.lower() for m in mods]

        def field_test(e: Dict[str, Any], f=fname, vts=value_tests, all_=match_all) -> bool:
            v = e.get(f)
            return all(t(v) for t in vts) if all_ else any(t(v) for t in vts)

        tests.append(field_test)
    return lambda e: all(t(e) for t in tests)


def _compile_selection(sel: Any) -> Callable[[Dict[str, Any]], bool]:
    if isinstance(sel, dict):
        return _compile_map(sel)
    if isinstance(sel, list):
        if all(isinstance(x, dict) for x in sel):
            maps = [_compile_map(x) for x in sel]
            return lambda e: any(m(e) for m in maps)
        words = [str(x).lower() for x in sel]
        return lambda e: any(w in _txt(v).lower() for w in words for v in e.values())
    raise SigmaError(f"Unsupported selection type: {type(sel).__name__}")


def _compile_condition(cond: str, selections: Dict[str, Callable]) -> Callable[[Dict[str, Any]], bool]:
    text = cond.strip()

    def expand(quant: str, pattern: str) -> str:
        names = list(selections) if pattern == "them" else [n for n in selections if fnmatch.fnmatchcase(n, pattern)]
        if not names:
            raise SigmaError(f"Condition '{quant} of {pattern}' matches no selection")
        joiner = " or " if quant == "1" else " and "
        return "(" + joiner.join(names) + ")"

    text = re.sub(r"\b(1|all)\s+of\s+([\w*]+)", lambda m: expand(m.group(1), m.group(2)), text)
    tokens = re.findall(r"\(|\)|\w+", text)
    pos = 0

    def peek() -> Optional[str]:
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def or_expr():
        parts = [and_expr()]
        while peek() == "or":
            take()
            parts.append(and_expr())
        return parts[0] if len(parts) == 1 else (lambda e, ps=parts: any(p(e) for p in ps))

    def and_expr():
        parts = [not_expr()]
        while peek() == "and":
            take()
            parts.append(not_expr())
        return parts[0] if len(parts) == 1 else (lambda e, ps=parts: all(p(e) for p in ps))

    def not_expr():
        if peek() == "not":
            take()
            inner = not_expr()
            return lambda e: not inner(e)
        tok = take()
        if tok == "(":
            inner = or_expr()
            if take() != ")":
                raise SigmaError("Unbalanced parentheses in condition")
            return inner
        if tok not in selections:
            raise SigmaError(f"Condition references unknown selection '{tok}'")
        return selections[tok]

    pred = or_expr()
    if peek() is not None:
        raise SigmaError(f"Trailing tokens in condition: {tokens[pos:]}")
    return pred


@dataclass
class SigmaRule:
    path: Path
    raw: Dict[str, Any]
    text: str
    is_correlation: bool = False
    predicate: Optional[Callable[[Dict[str, Any]], bool]] = None
    generate: bool = True

    @property
    def rule_id(self) -> str:
        return str(self.raw.get("id"))

    @property
    def name(self) -> str:
        return str(self.raw.get("name") or self.path.stem)

    @property
    def title(self) -> str:
        return str(self.raw.get("title"))

    @property
    def level(self) -> str:
        return str(self.raw.get("level", "medium"))

    @property
    def tags(self) -> List[str]:
        return list(self.raw.get("tags") or [])

    @property
    def attack_ids(self) -> List[str]:
        out = []
        for t in self.tags:
            m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", t.lower())
            if m:
                out.append(m.group(1).upper())
        return out

    @property
    def meta(self) -> Dict[str, Any]:
        return dict(self.raw.get("x-sentinel") or {})


@dataclass
class Detection:
    rule: SigmaRule
    events: List[Dict[str, Any]]
    group_key: Dict[str, Any] = field(default_factory=dict)

    @property
    def event_ids(self) -> List[str]:
        return [e["event_id"] for e in self.events]

    @property
    def first(self) -> datetime:
        return min(parse_ts(e["timestamp"]) for e in self.events)

    @property
    def last(self) -> datetime:
        return max(parse_ts(e["timestamp"]) for e in self.events)

    def entities(self) -> Dict[str, set]:
        users, hosts, ips = set(), set(), set()
        for e in self.events:
            u, h = e.get("user"), e.get("host")
            if u and u not in NON_GROUPING_USERS:
                users.add(u)
            if h and h not in NON_GROUPING_HOSTS:
                hosts.add(h)
            for k in ("src_ip", "dst_ip"):
                ip = e.get(k)
                if ip and ip not in NON_GROUPING_IPS:
                    if k == "dst_ip" and str(ip).startswith("10."):
                        continue  # internal targets are captured as hosts
                    ips.add(ip)
        return {"users": users, "hosts": hosts, "ips": ips}

    def summary(self) -> str:
        first = self.events[0]
        span = self.last - self.first
        mins = max(1, round(span.total_seconds() / 60))
        ctx = {k: first.get(k, "-") for k in ("user", "host", "src_ip", "dst_ip", "domain", "process", "parent_process",
                                               "service_name", "risk_type", "src_geo", "url", "client_app")}
        ctx["command_line_short"] = str(first.get("command_line", ""))[:90]
        ctx["count"] = len(self.events)
        ctx["distinct"] = len({e.get(self.group_key.get("_value_field", ""), "") for e in self.events})
        ctx["window"] = f"{mins} min"
        ctx["bytes_out_mb"] = round(max(int(e.get("bytes_out", 0) or 0) for e in self.events) / 1_000_000, 1)
        ctx.update({k: v for k, v in self.group_key.items() if not k.startswith("_")})
        tpl = self.rule.meta.get("summary")
        if tpl:
            try:
                return tpl.format(**ctx)
            except (KeyError, IndexError, ValueError):
                pass
        return f"{self.rule.title} ({len(self.events)} event(s))"


class SigmaEngine:
    def __init__(self, rules_dir: Path = RULES_DIR):
        self.rules: List[SigmaRule] = []
        for path in sorted(rules_dir.glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            raw = yaml.safe_load(text)
            rule = SigmaRule(path=path, raw=raw, text=text, is_correlation="correlation" in raw)
            if not rule.is_correlation:
                rule.predicate = self._compile_base(raw)
            self.rules.append(rule)
        self.by_name = {r.name: r for r in self.rules}
        for r in self.rules:
            if r.is_correlation and not r.raw["correlation"].get("generate", False):
                for ref in r.raw["correlation"]["rules"]:
                    if ref not in self.by_name:
                        raise SigmaError(f"{r.path.name}: correlation references unknown rule '{ref}'")
                    self.by_name[ref].generate = False

    @staticmethod
    def _compile_base(raw: Dict[str, Any]) -> Callable[[Dict[str, Any]], bool]:
        cat = (raw.get("logsource") or {}).get("category")
        if cat not in LOGSOURCE_MAP:
            raise SigmaError(f"Unsupported logsource category {cat!r}")
        ls = LOGSOURCE_MAP[cat]
        det = dict(raw["detection"])
        cond = det.pop("condition")
        selections = {name: _compile_selection(sel) for name, sel in det.items()}
        pred = _compile_condition(cond, selections)

        def full(e: Dict[str, Any]) -> bool:
            if e.get("source") not in ls["source"]:
                return False
            if "event_action" in ls and e.get("event_action") not in ls["event_action"]:
                return False
            return pred(e)

        return full

    def run(self, events: Iterable[Dict[str, Any]]) -> List[Detection]:
        events = list(events)
        matches: Dict[str, List[Dict[str, Any]]] = {r.name: [] for r in self.rules if not r.is_correlation}
        for e in events:
            for r in self.rules:
                if not r.is_correlation and r.predicate(e):
                    matches[r.name].append(e)
        detections: List[Detection] = []
        for r in self.rules:
            if r.is_correlation or not r.generate:
                continue
            for e in matches[r.name]:
                detections.append(Detection(rule=r, events=[e]))
        for r in self.rules:
            if r.is_correlation:
                detections.extend(self._correlate(r, matches))
        detections.sort(key=lambda d: d.first)
        return detections

    @staticmethod
    def _correlate(rule: SigmaRule, matches: Dict[str, List[Dict[str, Any]]]) -> List[Detection]:
        c = rule.raw["correlation"]
        span = _parse_timespan(c["timespan"])
        group_by = list(c.get("group-by") or [])
        ctype = c["type"]
        value_field = c.get("field")
        cond = c["condition"]
        op, threshold = next(iter(cond.items()))
        threshold = float(threshold)

        def satisfied(n: int) -> bool:
            return {"gte": n >= threshold, "gt": n > threshold, "lte": n <= threshold,
                    "lt": n < threshold, "eq": n == threshold}[op]

        pool: List[Dict[str, Any]] = []
        for ref in c["rules"]:
            pool.extend(matches.get(ref, []))
        groups: Dict[Tuple, List[Dict[str, Any]]] = {}
        for e in pool:
            groups.setdefault(tuple(str(e.get(g, "")) for g in group_by), []).append(e)

        out: List[Detection] = []
        for key, evs in groups.items():
            evs.sort(key=lambda e: e["timestamp"])
            times = [parse_ts(e["timestamp"]) for e in evs]
            i = 0
            n = len(evs)
            while i < n:
                j = i
                while j + 1 < n and times[j + 1] - times[i] <= span:
                    j += 1
                window = evs[i:j + 1]
                measure = len(window) if ctype == "event_count" else len({e.get(value_field) for e in window})
                if satisfied(measure):
                    # extend the burst while events keep arriving within the timespan of the previous one
                    while j + 1 < n and times[j + 1] - times[j] <= span:
                        j += 1
                    gk = dict(zip(group_by, key))
                    if value_field:
                        gk["_value_field"] = value_field
                    out.append(Detection(rule=rule, events=evs[i:j + 1], group_key=gk))
                    i = j + 1
                else:
                    i += 1
        return out


@dataclass
class AlertGroup:
    detections: List[Detection]

    @property
    def first(self) -> datetime:
        return min(d.first for d in self.detections)

    @property
    def last(self) -> datetime:
        return max(d.last for d in self.detections)

    @property
    def primary(self) -> Detection:
        return max(self.detections, key=lambda d: (LEVEL_RANK.get(d.rule.level, 0), -d.first.timestamp()))

    @property
    def level(self) -> str:
        return self.primary.rule.level

    def entities(self) -> Dict[str, List[str]]:
        users, hosts, ips = set(), set(), set()
        for d in self.detections:
            ents = d.entities()
            users |= ents["users"]
            hosts |= ents["hosts"]
            ips |= ents["ips"]
        return {"users": sorted(users), "hosts": sorted(hosts), "ips": sorted(ips)}

    def event_ids(self) -> List[str]:
        seen, out = set(), []
        for d in sorted(self.detections, key=lambda d: d.first):
            for eid in d.event_ids:
                if eid not in seen:
                    seen.add(eid)
                    out.append(eid)
        return out


def group_detections(detections: List[Detection], max_gap: timedelta = timedelta(minutes=90)) -> List[AlertGroup]:
    """Union detections that share a user, host or IP and are within ``max_gap`` of each other."""
    n = len(detections)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    ents = [detections[i].entities() for i in range(n)]
    for i in range(n):
        for j in range(i + 1, n):
            a, b = detections[i], detections[j]
            gap = max((b.first - a.last).total_seconds(), (a.first - b.last).total_seconds())
            if gap > max_gap.total_seconds():
                continue
            if (ents[i]["users"] & ents[j]["users"]) or (ents[i]["hosts"] & ents[j]["hosts"]) or \
                    (ents[i]["ips"] & ents[j]["ips"]):
                parent[find(i)] = find(j)
    buckets: Dict[int, List[Detection]] = {}
    for i in range(n):
        buckets.setdefault(find(i), []).append(detections[i])
    groups = [AlertGroup(sorted(ds, key=lambda d: d.first)) for ds in buckets.values()]
    groups.sort(key=lambda g: g.first)
    return groups


_engine: Optional[SigmaEngine] = None


def get_engine() -> SigmaEngine:
    global _engine
    if _engine is None:
        _engine = SigmaEngine()
    return _engine
