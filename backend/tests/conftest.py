"""Test configuration: a throwaway database, no network calls, no case-memory writes."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="sentinelai-tests-"))
os.environ["DATABASE_URL"] = f"sqlite:///{(_TMP / 'test.db').as_posix()}"
os.environ["CHECKPOINT_DB"] = str(_TMP / "checkpoints.db")
os.environ["GUARDRAILS"] = "heuristic"  # no Prompt Guard network calls
os.environ["CASE_MEMORY"] = "false"

BACKEND = Path(__file__).resolve().parent.parent
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

import pytest  # noqa: E402


@pytest.fixture(scope="session")
def db():
    from app.db import SessionLocal, init_db
    from app.services.detection import run_detection

    init_db()
    s = SessionLocal()
    run_detection(s)
    yield s
    s.close()
