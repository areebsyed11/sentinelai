"""Per-investigation tool context: the shared evidence ledger, event emitter and guardrail settings.

Tools are plain functions; the active investigation is carried in a context variable so the same tool
objects can serve many investigations running in different threads.
"""

from __future__ import annotations

import contextvars
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from app.data.store import parse_ts


@dataclass
class EvidenceItem:
    id: str
    kind: str  # event | user | asset | ticket | travel | ioc | history | attack | cve | case
    title: str
    summary: str
    data: Dict[str, Any]
    agent: str
    tool: str
    timestamp: Optional[str] = None


class EvidenceLedger:
    """Blackboard of every record any agent has retrieved. Citations are verified against it."""

    def __init__(self) -> None:
        self._items: Dict[str, EvidenceItem] = {}
        self._lock = threading.Lock()

    def add(self, item: EvidenceItem) -> bool:
        with self._lock:
            if item.id in self._items:
                return False
            self._items[item.id] = item
            return True

    def has(self, eid: str) -> bool:
        return eid.upper() in {k.upper() for k in self._items}

    def get(self, eid: str) -> Optional[EvidenceItem]:
        for k, v in self._items.items():
            if k.upper() == eid.upper():
                return v
        return None

    def ids(self) -> List[str]:
        return list(self._items)

    def items(self) -> List[EvidenceItem]:
        return list(self._items.values())

    def digest(self, limit: int = 80) -> List[Dict[str, str]]:
        return [{"id": i.id, "kind": i.kind, "summary": i.summary[:160], "by": i.agent} for i in self.items()[:limit]]


Emitter = Callable[[str, Dict[str, Any]], None]


@dataclass
class ToolContext:
    alert: Dict[str, Any]
    ledger: EvidenceLedger
    emit: Emitter = lambda kind, data: None
    guard_mode: str = "full"
    use_case_memory: bool = False
    agent: str = "system"
    tool_calls: int = 0
    guard_flags: List[Dict[str, Any]] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def default_window(self, hours: float = 6.0) -> Tuple[str, str]:
        first = parse_ts(self.alert.get("first_seen")) or parse_ts(self.alert.get("timestamp"))
        last = parse_ts(self.alert.get("last_seen")) or first
        if not first:
            return "", ""
        s = first - timedelta(hours=hours)
        e = (last or first) + timedelta(hours=hours)
        return s.strftime("%Y-%m-%dT%H:%M:%SZ"), e.strftime("%Y-%m-%dT%H:%M:%SZ")


_ctx: contextvars.ContextVar[Optional[ToolContext]] = contextvars.ContextVar("tool_ctx", default=None)


def current() -> ToolContext:
    ctx = _ctx.get()
    if ctx is None:
        # Tools used outside an investigation (e.g. the Hunt page) get a throwaway context.
        ctx = ToolContext(alert={}, ledger=EvidenceLedger(), guard_mode="heuristic")
    return ctx


@contextmanager
def use_context(ctx: ToolContext) -> Iterator[ToolContext]:
    tok = _ctx.set(ctx)
    try:
        yield ctx
    finally:
        _ctx.reset(tok)


@contextmanager
def acting_as(agent: str) -> Iterator[None]:
    ctx = _ctx.get()
    if ctx is None:
        yield
        return
    prev = ctx.agent
    ctx.agent = agent
    try:
        yield
    finally:
        ctx.agent = prev


def now_ms() -> int:
    return int(time.time() * 1000)
