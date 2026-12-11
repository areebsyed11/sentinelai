"""Which investigations the SOC dashboard shows (Report History, Approvals, Overview, Alert Queue).

Benchmark runs (IDs starting with EVAL-) belong to the Evaluation Lab only, and investigations of
labeled scenarios outside the DEMO_SCENARIOS set are hidden along with their alerts. Nothing is
deleted: the records stay in SQLite and remain reachable by ID and from the Evaluation Lab.
"""

from __future__ import annotations

from typing import Iterable, List

from sqlalchemy.orm import Query, Session

from app.config import settings
from app.models import Alert, Investigation

BENCHMARK_INVESTIGATION_PREFIX = "EVAL-"


def exclude_benchmark_runs(query: Query) -> Query:
    """SQL filter removing Evaluation Lab benchmark investigations."""
    return query.filter(~Investigation.id.like(f"{BENCHMARK_INVESTIGATION_PREFIX}%"))


def is_dashboard_investigation(inv: Investigation, db: Session) -> bool:
    if inv.id.startswith(BENCHMARK_INVESTIGATION_PREFIX):
        return False
    alert = db.get(Alert, inv.alert_id)
    if alert is None:
        return True
    return settings.is_scenario_visible(alert.scenario_id, bool(alert.is_benchmark_scenario))


def dashboard_investigations(items: Iterable[Investigation], db: Session) -> List[Investigation]:
    return [i for i in items if is_dashboard_investigation(i, db)]
