"""Investigation execution, live SSE streaming pub/sub, persistence, and report export."""

from __future__ import annotations

import asyncio
import json
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.agents.baselines import run_single_agent_baseline, run_single_prompt_baseline
from app.agents.graph import run_multi_agent_investigation
from app.config import settings
from app.database import SessionLocal
from app.models import AgentTrace, Alert, Investigation


class LiveEventBroker:
    """Thread-safe in-memory pub/sub broker for streaming real-time agent steps over SSE."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: Dict[str, List[tuple[asyncio.AbstractEventLoop, asyncio.Queue]]] = {}
        self._history: Dict[str, List[Dict[str, Any]]] = {}

    def publish(self, investigation_id: str, event: Dict[str, Any]) -> None:
        with self._lock:
            self._history.setdefault(investigation_id, []).append(event)
            subs = list(self._subscribers.get(investigation_id, []))
        for loop, queue in subs:
            try:
                loop.call_soon_threadsafe(queue.put_nowait, event)
            except Exception:
                pass

    def subscribe(self, investigation_id: str, loop: asyncio.AbstractEventLoop) -> tuple[asyncio.Queue, List[Dict[str, Any]]]:
        queue: asyncio.Queue = asyncio.Queue()
        with self._lock:
            history = list(self._history.get(investigation_id, []))
            self._subscribers.setdefault(investigation_id, []).append((loop, queue))
        return queue, history

    def unsubscribe(self, investigation_id: str, queue: asyncio.Queue) -> None:
        with self._lock:
            subs = self._subscribers.get(investigation_id, [])
            self._subscribers[investigation_id] = [item for item in subs if item[1] is not queue]

    def cleanup_history(self, investigation_id: str) -> None:
        with self._lock:
            self._history.pop(investigation_id, None)


event_broker = LiveEventBroker()


def alert_to_agent_payload(alert: Alert) -> Dict[str, Any]:
    """Serialize an Alert for agent consumption, strictly EXCLUDING all ground-truth evaluation labels."""
    return {
        "alert_id": alert.id,
        "title": alert.title,
        "category": alert.category,
        "source_system": alert.source_system,
        "initial_severity": alert.initial_severity,
        "description": alert.description,
        "timestamp": alert.timestamp,
        "affected_user": alert.affected_user,
        "affected_host": alert.affected_host,
        "source_ip": alert.source_ip,
        "destination_ip": alert.destination_ip,
        "indicators": alert.indicators or [],
    }


def execute_investigation_sync(
    investigation_id: str,
    alert_id: str,
    architecture_mode: str = "multi_agent",
    emit_events: bool = True,
) -> Investigation:
    """Run an investigation synchronously (used by background worker and evaluation harness)."""
    db: Session = SessionLocal()
    t_start = time.perf_counter()
    try:
        alert = db.get(Alert, alert_id)
        inv = db.get(Investigation, investigation_id)
        if not alert or not inv:
            raise ValueError(f"Alert {alert_id} or Investigation {investigation_id} not found.")

        alert.status = "investigating"
        db.commit()

        payload = alert_to_agent_payload(alert)
        cb = (lambda ev: event_broker.publish(investigation_id, ev)) if emit_events else None

        if emit_events:
            event_broker.publish(
                investigation_id,
                {
                    "event": "investigation_started",
                    "investigation_id": investigation_id,
                    "alert_id": alert_id,
                    "architecture_mode": architecture_mode,
                    "llm_provider": settings.llm_provider,
                    "llm_model": settings.llm_model,
                },
            )

        if architecture_mode == "single_prompt":
            result = run_single_prompt_baseline(investigation_id, payload, event_callback=cb)
        elif architecture_mode == "single_agent":
            result = run_single_agent_baseline(investigation_id, payload, event_callback=cb)
        elif architecture_mode == "multi_agent_no_critic":
            result = run_multi_agent_investigation(
                investigation_id, payload, enable_critic=False, event_callback=cb
            )
        else:
            result = run_multi_agent_investigation(
                investigation_id, payload, enable_critic=True, event_callback=cb
            )

        duration_sec = round(time.perf_counter() - t_start, 2)

        inv.verdict = result.get("verdict")
        inv.severity = result.get("severity")
        inv.confidence_score = result.get("confidence_score")
        inv.confidence_breakdown = result.get("confidence_breakdown", {})
        inv.evidence_quality_score = result.get("evidence_quality_score")
        inv.requires_human_approval = bool(result.get("requires_human_approval", False))
        inv.approval_reasons = result.get("approval_reasons", [])
        inv.approval_status = "pending" if inv.requires_human_approval else "not_required"
        inv.status = "awaiting_approval" if inv.requires_human_approval else "completed"

        inv.executive_summary = result.get("executive_summary")
        inv.investigation_plan = result.get("investigation_plan", [])
        inv.timeline = result.get("timeline", [])
        inv.observed_evidence = result.get("observed_evidence", [])
        inv.mitre_techniques = result.get("mitre_techniques", [])
        inv.cve_references = result.get("cve_references", [])
        inv.agent_findings = {
            "log_analyst": result.get("log_analyst_findings", {}),
            "context_agent": result.get("context_findings", {}),
            "threat_intel": result.get("threat_intel_findings", {}),
        }
        inv.critic_review = result.get("critic_review", {})
        inv.recommended_actions = result.get("recommended_actions", [])
        inv.verification_audit = result.get("verification_audit", {})
        inv.tool_calls_count = int(result.get("tool_calls_count", 0))
        inv.critic_loops_used = int(result.get("reinvestigation_round", 0))
        inv.duration_seconds = duration_sec
        inv.completed_at = datetime.now(timezone.utc)

        # Save all agent traces
        for tr in result.get("traces", []):
            db.add(
                AgentTrace(
                    investigation_id=investigation_id,
                    step_order=tr["step_order"],
                    agent_name=tr["agent_name"],
                    action_type=tr["action_type"],
                    summary=tr["summary"],
                    tool_name=tr.get("tool_name"),
                    tool_input=tr.get("tool_input"),
                    tool_output_preview=tr.get("tool_output_preview"),
                    evidence_ids=tr.get("evidence_ids", []),
                    duration_ms=int(tr.get("duration_ms", 0)),
                )
            )

        alert.status = "awaiting_approval" if inv.requires_human_approval else "triaged"
        db.commit()
        db.refresh(inv)

        if emit_events:
            event_broker.publish(
                investigation_id,
                {
                    "event": "investigation_completed",
                    "investigation_id": investigation_id,
                    "status": inv.status,
                    "verdict": inv.verdict,
                    "severity": inv.severity,
                    "confidence_score": inv.confidence_score,
                    "evidence_quality_score": inv.evidence_quality_score,
                    "requires_human_approval": inv.requires_human_approval,
                    "duration_seconds": duration_sec,
                },
            )
        return inv

    except Exception as exc:
        duration_sec = round(time.perf_counter() - t_start, 2)
        inv = db.get(Investigation, investigation_id)
        alert = db.get(Alert, alert_id)
        if inv:
            inv.status = "failed"
            inv.error_message = str(exc)
            inv.duration_seconds = duration_sec
            inv.completed_at = datetime.now(timezone.utc)
        if alert and alert.status == "investigating":
            alert.status = "open"
        db.commit()
        if emit_events:
            event_broker.publish(
                investigation_id,
                {
                    "event": "investigation_failed",
                    "investigation_id": investigation_id,
                    "error": str(exc),
                },
            )
        raise
    finally:
        db.close()


def start_investigation_async(
    db: Session,
    alert_id: str,
    architecture_mode: str = "multi_agent",
) -> Investigation:
    """Create Investigation row in SQLite and launch live multi-agent execution in a background thread."""
    alert = db.get(Alert, alert_id)
    if not alert:
        raise ValueError(f"Alert '{alert_id}' not found.")

    inv_id = f"INV-{uuid.uuid4().hex[:8].upper()}"
    inv = Investigation(
        id=inv_id,
        alert_id=alert.id,
        architecture_mode=architecture_mode,
        llm_provider=settings.llm_provider,
        llm_model=settings.llm_model,
        status="running",
        approval_status="not_required",
    )
    db.add(inv)
    db.commit()
    db.refresh(inv)

    def _worker():
        try:
            execute_investigation_sync(inv_id, alert.id, architecture_mode=architecture_mode, emit_events=True)
        except Exception:
            # Error already persisted to DB and published to SSE subscribers
            pass

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    return inv


def render_markdown_report(inv: Investigation, alert: Alert) -> str:
    """Render a structured, evidence-traceable Markdown incident report."""
    lines = [
        f"# SentinelAI Incident Investigation Report — {inv.id}",
        "",
        "## 1. Alert Metadata",
        f"- **Alert ID:** `{alert.id}` ({alert.scenario_id or 'Custom'})",
        f"- **Title:** {alert.title}",
        f"- **Category:** `{alert.category}` | **Source:** {alert.source_system}",
        f"- **Entities:** User=`{alert.affected_user or 'N/A'}` | Host=`{alert.affected_host or 'N/A'}` | Source IP=`{alert.source_ip or 'N/A'}`",
        f"- **Architecture Mode:** `{inv.architecture_mode}` | **LLM:** `{inv.llm_provider}/{inv.llm_model}`",
        "",
        "## 2. Triage Verdict & Scoring",
        f"- **Verdict:** `{(inv.verdict or 'pending').upper()}`",
        f"- **Severity:** `{(inv.severity or 'pending').upper()}`",
        f"- **Confidence Score:** `{round((inv.confidence_score or 0) * 100, 1)}%`",
        f"- **Evidence Quality Score:** `{inv.evidence_quality_score or 0}/100`",
        f"- **Human Approval Required:** `{'YES' if inv.requires_human_approval else 'NO'}` (Status: `{inv.approval_status}`)",
        f"- **Duration:** `{inv.duration_seconds or 0}s` | **Tool Calls:** `{inv.tool_calls_count}` | **Critic Loops:** `{inv.critic_loops_used}`",
        "",
        "## 3. Executive Summary (AI-Generated Analysis)",
        inv.executive_summary or "_No summary generated._",
        "",
        "## 4. Correlated Event Timeline (Observed Log Evidence)",
    ]
    if inv.timeline:
        for ev in inv.timeline:
            lines.append(
                f"- `{ev.get('timestamp')}` | **`{ev.get('event_id')}`** (`{ev.get('source')}`) — {ev.get('summary')}"
            )
    else:
        lines.append("- _No correlated log events retrieved._")

    lines.extend(["", "## 5. MITRE ATT&CK & CVE Intelligence (RAG-Grounded)"])
    if inv.mitre_techniques:
        for m in inv.mitre_techniques:
            lines.append(
                f"- **`{m.get('technique_id')}` — {m.get('name')}** ({m.get('tactic')}): {m.get('relevance')}"
            )
    else:
        lines.append("- _No malicious MITRE ATT&CK techniques mapped._")

    if inv.cve_references:
        lines.append("")
        for c in inv.cve_references:
            lines.append(f"- **`{c.get('cve_id')}`** ({c.get('severity', '').upper()}): {c.get('relevance')}")

    lines.extend(["", "## 6. Critic Agent Verification"])
    critic = inv.critic_review or {}
    lines.append(f"- **Summary:** {critic.get('critique_summary', 'N/A')}")
    if critic.get("benign_explanation_assessment"):
        lines.append(f"- **Benign Hypothesis Assessment:** {critic['benign_explanation_assessment']}")
    gate = critic.get("adjustment_gate")
    if gate and gate.get("recommended_verdict"):
        state_txt = "accepted" if gate.get("accepted") else "rejected"
        lines.append(
            f"- **Critic recommendation `{gate['recommended_verdict']}` {state_txt} by evidence gate:** {gate.get('reason')}"
        )

    lines.extend(["", "## 7. Recommended Response Actions (Read-Only Advisory)"])
    for idx, act in enumerate(inv.recommended_actions or [], start=1):
        lines.append(
            f"{idx}. **[{str(act.get('priority', 'medium')).upper()}]** {act.get('action')} — _{act.get('rationale', '')}_"
        )

    lines.extend(
        [
            "",
            "---",
            "_Generated by SentinelAI (Read-Only Autonomous Multi-Agent SOC Prototype). No live containment actions were executed._",
        ]
    )
    return "\n".join(lines)
