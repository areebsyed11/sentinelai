"""HQL - a small KQL/Lucene-style query language over the telemetry lake.

Agents and analysts write the same queries, e.g.::

    source:auth AND outcome:failure AND src_ip:198.51.100.23
    process:powershell.exe AND command_line:*-enc*
    bytes_out:>50000000 AND NOT domain:backup.offsite-vault.net
    user:sarah.chen (source:network OR source:endpoint)
    "DownloadString"

Grammar::

    query    := or_expr
    or_expr  := and_expr ("OR" and_expr)*
    and_expr := not_expr (["AND"] not_expr)*        # adjacency means AND
    not_expr := "NOT" not_expr | "-" atom | atom
    atom     := "(" or_expr ")" | field ":" value | value
    value    := word | "quoted phrase" | (">"|">="|"<"|"<=") number | "*"

* ``field:value`` is a case-insensitive exact match; ``*`` and ``?`` are wildcards.
* ``field:*`` tests that the field exists.
* A bare value is a case-insensitive substring search across every field.
* ``ip:`` matches ``src_ip`` or ``dst_ip``; ``text:`` searches all text fields.

Errors are raised as :class:`HQLError` with a message an LLM can act on.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

Predicate = Callable[[Dict[str, Any]], bool]

FIELD_ALIASES = {
    "ip": ["src_ip", "dst_ip"],
    "src": ["src_ip"],
    "dst": ["dst_ip"],
    "username": ["user"],
    "hostname": ["host"],
    "cmd": ["command_line"],
    "commandline": ["command_line"],
    "parent": ["parent_process"],
    "image": ["process"],
    "code": ["event_code"],
    "action": ["event_action"],
    "subject": ["email_subject"],
    "sender": ["email_from"],
}

KNOWN_FIELDS = {
    "event_id", "timestamp", "source", "event_code", "event_action", "outcome", "user", "host", "src_ip", "src_geo",
    "dst_ip", "dst_port", "dst_zone", "protocol", "domain", "url", "http_method", "url_category", "bytes_out", "bytes_in",
    "logon_type", "auth_method", "failure_status", "failure_reason", "mfa", "user_agent", "device_id", "device_compliant",
    "app", "client_app", "risk_type", "risk_level", "risk_detail", "email_from", "email_subject", "attachment",
    "attachment_sha256", "gateway_verdict", "process", "parent_process", "command_line", "process_signed", "signer",
    "process_path", "process_sha256", "script_block", "service_name", "image_path", "message", "rule_name", "condition",
    "forward_to", "move_to_folder", "mark_as_read", "item_count", "folders", "client", "target_user", "method",
}


class HQLError(ValueError):
    """A query could not be parsed; the message explains how to fix it."""


@dataclass
class Token:
    kind: str  # LP RP AND OR NOT TERM
    text: str


_TOKEN_RE = re.compile(r'\s*(?:(\()|(\))|("(?:[^"\\]|\\.)*")|([^\s()"]+(?:"(?:[^"\\]|\\.)*")?))')


def tokenize(query: str) -> List[Token]:
    tokens: List[Token] = []
    pos = 0
    query = query.strip()
    while pos < len(query):
        m = _TOKEN_RE.match(query, pos)
        if not m or m.end() == pos:
            raise HQLError(f"Unexpected character at position {pos}: {query[pos:pos + 15]!r}")
        pos = m.end()
        lp, rp, quoted, word = m.groups()
        if lp:
            tokens.append(Token("LP", "("))
        elif rp:
            tokens.append(Token("RP", ")"))
        elif quoted:
            tokens.append(Token("TERM", quoted))
        elif word:
            up = word.upper()
            if up in ("AND", "&&"):
                tokens.append(Token("AND", word))
            elif up in ("OR", "||"):
                tokens.append(Token("OR", word))
            elif up == "NOT":
                tokens.append(Token("NOT", word))
            else:
                tokens.append(Token("TERM", word))
    return tokens


def _unquote(v: str) -> str:
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        return v[1:-1].replace('\\"', '"')
    return v


def _as_text(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _value_matcher(raw: str) -> Callable[[Any], bool]:
    raw = _unquote(raw)
    m = re.fullmatch(r"(>=|<=|>|<)\s*(-?\d+(?:\.\d+)?)", raw)
    if m:
        op, num = m.group(1), float(m.group(2))

        def cmp(v: Any) -> bool:
            try:
                x = float(v)
            except (TypeError, ValueError):
                return False
            return {">": x > num, ">=": x >= num, "<": x < num, "<=": x <= num}[op]

        return cmp
    m = re.fullmatch(r"(>=|<=|>|<)\s*(\d{4}-\d{2}-\d{2}(?:[T ][\d:.]+)?Z?)", raw)
    if m:  # ISO timestamps compare correctly as strings
        op, bound = m.group(1), m.group(2).replace(" ", "T")

        def tcmp(v: Any) -> bool:
            if v is None:
                return False
            x = str(v)
            return {">": x > bound, ">=": x >= bound, "<": x < bound, "<=": x <= bound}[op]

        return tcmp
    if re.fullmatch(r"(>=|<=|>|<).*", raw):
        raise HQLError(f"Cannot compare {raw!r}: use a number (bytes_out:>50000000) or an ISO time "
                       f"(timestamp:>=2026-12-01T08:00:00Z).")
    low = raw.lower()
    if low == "*":
        return lambda v: v is not None and v != ""
    if "*" in low or "?" in low:
        return lambda v: v is not None and fnmatch.fnmatchcase(_as_text(v).lower(), low)
    return lambda v: v is not None and _as_text(v).lower() == low


def _term_predicate(text: str) -> Predicate:
    raw = text
    if not raw.startswith('"') and ":" in raw:
        field, value = raw.split(":", 1)
        field = field.strip().lower()
        if not value:
            raise HQLError(f"Missing value after '{field}:'. Example: {field}:something or {field}:* (exists).")
        fields = FIELD_ALIASES.get(field, [field])
        if field == "text":
            needle = _unquote(value).lower().strip("*")
            return lambda e: any(needle in _as_text(v).lower() for v in e.values())
        unknown = [f for f in fields if f not in KNOWN_FIELDS]
        if unknown:
            close = [k for k in KNOWN_FIELDS if k.startswith(field[:3])][:6]
            raise HQLError(f"Unknown field '{field}'. Similar fields: {', '.join(sorted(close)) or 'none'}. "
                           f"Use a bare quoted value for free-text search.")
        match = _value_matcher(value)
        return lambda e: any(match(e.get(f)) for f in fields)
    needle = _unquote(raw).lower().strip("*")
    if not needle:
        return lambda e: True
    return lambda e: any(needle in _as_text(v).lower() for v in e.values())


class _Parser:
    def __init__(self, tokens: List[Token]):
        self.t = tokens
        self.i = 0

    def peek(self) -> Optional[Token]:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self) -> Token:
        tok = self.t[self.i]
        self.i += 1
        return tok

    def parse(self) -> Predicate:
        if not self.t:
            return lambda e: True
        pred = self.or_expr()
        if self.peek() is not None:
            raise HQLError(f"Unexpected token {self.peek().text!r}. Check parentheses and AND/OR placement.")
        return pred

    def or_expr(self) -> Predicate:
        parts = [self.and_expr()]
        while self.peek() and self.peek().kind == "OR":
            self.take()
            parts.append(self.and_expr())
        if len(parts) == 1:
            return parts[0]
        return lambda e: any(p(e) for p in parts)

    def and_expr(self) -> Predicate:
        parts = [self.not_expr()]
        while self.peek() and self.peek().kind in ("AND", "NOT", "TERM", "LP"):
            if self.peek().kind == "AND":
                self.take()
            parts.append(self.not_expr())
        if len(parts) == 1:
            return parts[0]
        return lambda e: all(p(e) for p in parts)

    def not_expr(self) -> Predicate:
        tok = self.peek()
        if tok is None:
            raise HQLError("Query ends unexpectedly (dangling AND/OR/NOT?).")
        if tok.kind == "NOT":
            self.take()
            inner = self.not_expr()
            return lambda e: not inner(e)
        if tok.kind == "TERM" and tok.text.startswith("-") and len(tok.text) > 1:
            self.take()
            inner = _term_predicate(tok.text[1:])
            return lambda e: not inner(e)
        return self.atom()

    def atom(self) -> Predicate:
        tok = self.take()
        if tok.kind == "LP":
            inner = self.or_expr()
            if not self.peek() or self.peek().kind != "RP":
                raise HQLError("Missing closing parenthesis ')'.")
            self.take()
            return inner
        if tok.kind == "TERM":
            return _term_predicate(tok.text)
        raise HQLError(f"Unexpected {tok.text!r}. A query needs a term such as field:value.")


def compile_query(query: str) -> Predicate:
    """Compile an HQL string into a predicate over event dicts."""
    return _Parser(tokenize(query or "")).parse()
