"""Within-subject analyst study: triage alerts with and without the AI report, measuring accuracy and time.

Each session gets alerts that already have a finished AI investigation. Conditions alternate and are
counterbalanced across sessions (session k gives the AI report to the alerts the previous session did without),
so every alert is seen in both conditions across participants.
"""

from __future__ import annotations

import random
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select

from app.data.store import load_ground_truth
from app.models import Alert, Investigation, StudySession, StudyTrial
from app.services.detection import alert_context
from app.services.evaluation import stats as S


def _now() -> datetime:
    return datetime.now(timezone.utc)


def eligible_alerts(db) -> List[Dict[str, Any]]:
    """Alerts with a completed agentic investigation, preferring test-split scenarios."""
    gt = load_ground_truth()["by_id"]
    rows = db.execute(select(Investigation.alert_id, func.max(Investigation.created_at))
                      .where(Investigation.status == "completed", Investigation.report.is_not(None),
                             Investigation.pipeline.in_(("multi_agent", "multi_agent_no_critic")))
                      .group_by(Investigation.alert_id)).all()
    out = []
    for alert_id, _ in rows:
        alert = db.get(Alert, alert_id)
        if alert is None or not alert.scenario_id or alert.scenario_id not in gt:
            continue
        inv = db.scalars(select(Investigation).where(Investigation.alert_id == alert_id, Investigation.status == "completed",
                                                     Investigation.pipeline.in_(("multi_agent", "multi_agent_no_critic")))
                         .order_by(Investigation.created_at.desc()).limit(1)).first()
        s = gt[alert.scenario_id]
        out.append({"alert_id": alert_id, "scenario_id": alert.scenario_id, "split": s["split"],
                    "expected": s["expected_verdict"], "investigation_id": inv.id})
    out.sort(key=lambda x: (x["split"] != "test", x["scenario_id"]))
    return out


def create_session(db, participant: str, experience: Optional[str], n_trials: int = 8) -> StudySession:
    pool = eligible_alerts(db)
    if len(pool) < 2:
        raise ValueError("The study needs at least two alerts with a completed agentic investigation. "
                         "Run a few investigations (or an experiment) first.")
    # Balance verdict classes: round-robin over expected verdicts.
    by_class: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for a in pool:
        by_class[a["expected"]].append(a)
    picked: List[Dict[str, Any]] = []
    while len(picked) < min(n_trials, len(pool)):
        for cls in ("confirmed_incident", "false_positive", "suspicious"):
            if by_class[cls] and len(picked) < n_trials:
                picked.append(by_class[cls].pop(0))
        if not any(by_class.values()):
            break
    k = db.scalar(select(func.count(StudySession.id))) or 0
    session = StudySession(id="STU-" + uuid.uuid4().hex[:6].upper(), participant=participant.strip()[:80] or "anonymous",
                           experience=experience)
    db.add(session)
    rng = random.Random(session.id)
    order = list(range(len(picked)))
    rng.shuffle(order)
    for pos, idx in enumerate(order):
        a = picked[idx]
        condition = "with_ai" if (idx + k) % 2 == 0 else "without_ai"
        db.add(StudyTrial(session_id=session.id, position=pos, alert_id=a["alert_id"], scenario_id=a["scenario_id"],
                          condition=condition, investigation_id=a["investigation_id"] if condition == "with_ai" else None))
    db.commit()
    return session


def trial_view(db, trial: StudyTrial) -> Dict[str, Any]:
    alert = db.get(Alert, trial.alert_id)
    view = {"id": trial.id, "position": trial.position, "condition": trial.condition, "alert": alert_context(alert),
            "started_at": trial.started_at.isoformat() if trial.started_at else None,
            "submitted": trial.submitted_at is not None}
    if trial.condition == "with_ai" and trial.investigation_id:
        inv = db.get(Investigation, trial.investigation_id)
        if inv and inv.report:
            view["ai_report"] = {k: inv.report.get(k) for k in (
                "verdict", "severity", "confidence", "executive_summary", "verdict_rationale", "key_findings",
                "mitre_techniques", "recommended_actions", "cited_evidence", "benign_explanations_considered")}
    return view


def session_view(db, session: StudySession) -> Dict[str, Any]:
    trials = db.scalars(select(StudyTrial).where(StudyTrial.session_id == session.id).order_by(StudyTrial.position)).all()
    return {"id": session.id, "participant": session.participant, "experience": session.experience,
            "created_at": session.created_at.isoformat(),
            "trials": [{"id": t.id, "position": t.position, "condition": t.condition, "alert_id": t.alert_id,
                        "submitted": t.submitted_at is not None, "duration_s": t.duration_s} for t in trials]}


def start_trial(db, trial: StudyTrial) -> None:
    if trial.started_at is None:
        trial.started_at = _now()
        db.commit()


def submit_trial(db, trial: StudyTrial, verdict: str, severity: str, confidence: int) -> Dict[str, Any]:
    if trial.submitted_at is not None:
        raise ValueError("Trial already submitted.")
    now = _now()
    started = trial.started_at or now
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    gt = load_ground_truth()["by_id"].get(trial.scenario_id or "", {})
    trial.verdict, trial.severity, trial.confidence = verdict, severity, max(1, min(5, int(confidence)))
    trial.submitted_at = now
    trial.duration_s = round((now - started).total_seconds(), 1)
    trial.correct = verdict == gt.get("expected_verdict")
    db.commit()
    return {"correct": trial.correct, "expected_verdict": gt.get("expected_verdict"),
            "expected_severity": gt.get("expected_severity"), "duration_s": trial.duration_s, "notes": gt.get("notes")}


def study_summary(db) -> Dict[str, Any]:
    trials = db.scalars(select(StudyTrial).where(StudyTrial.submitted_at.is_not(None))).all()
    by_cond: Dict[str, List[StudyTrial]] = defaultdict(list)
    per_participant: Dict[str, Dict[str, List[StudyTrial]]] = defaultdict(lambda: defaultdict(list))
    for t in trials:
        by_cond[t.condition].append(t)
        per_participant[t.session_id][t.condition].append(t)
    conds = {}
    for c, ts in by_cond.items():
        conds[c] = {"trials": len(ts), "accuracy": S.bootstrap_ci([1.0 if t.correct else 0.0 for t in ts]),
                    "time_s": {"mean": S.mean([t.duration_s for t in ts]), "std": S.std([t.duration_s for t in ts])},
                    "confidence": S.mean([t.confidence for t in ts])}
    paired = [p for p in per_participant.values() if p.get("with_ai") and p.get("without_ai")]
    t_ai = [S.mean([t.duration_s for t in p["with_ai"]]) for p in paired]
    t_no = [S.mean([t.duration_s for t in p["without_ai"]]) for p in paired]
    a_ai = [S.mean([1.0 if t.correct else 0.0 for t in p["with_ai"]]) for p in paired]
    a_no = [S.mean([1.0 if t.correct else 0.0 for t in p["without_ai"]]) for p in paired]
    # When the AI was shown, how often did analysts follow it, and how often did following it go wrong?
    followed = wrong_follow = 0
    ai_trials = by_cond.get("with_ai", [])
    for t in ai_trials:
        inv = db.get(Investigation, t.investigation_id) if t.investigation_id else None
        if inv and inv.verdict == t.verdict:
            followed += 1
            if not t.correct:
                wrong_follow += 1
    return {"participants": len(per_participant), "paired_participants": len(paired), "conditions": conds,
            "time_wilcoxon": S.wilcoxon(t_ai, t_no), "accuracy_wilcoxon": S.wilcoxon(a_ai, a_no),
            "ai_agreement_rate": round(followed / len(ai_trials), 4) if ai_trials else None,
            "over_reliance_rate": round(wrong_follow / followed, 4) if followed else None}
