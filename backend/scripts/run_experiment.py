"""Run an evaluation experiment from the command line.

    python scripts/run_experiment.py experiments/ablation.yaml --dry-run
    python scripts/run_experiment.py experiments/ablation.yaml
    python scripts/run_experiment.py --resume EXP-1A2B3C
    python scripts/run_experiment.py --report EXP-1A2B3C > report.md

Runs are resumable: if a provider's daily quota runs out the experiment pauses, and --resume continues it.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.db import SessionLocal, init_db  # noqa: E402
from app.models import Experiment  # noqa: E402
from app.services.evaluation import runner  # noqa: E402
from app.services.evaluation.report import render_markdown  # noqa: E402
from app.services.evaluation.summary import case_rows, summarise_cases  # noqa: E402


def progress(exp_id: str) -> None:
    last = None
    while runner.is_running(exp_id):
        db = SessionLocal()
        try:
            e = db.get(Experiment, exp_id)
            line = f"{e.done_cases}/{e.total_cases} done, {e.failed_cases} failed"
        finally:
            db.close()
        if line != last:
            print(time.strftime("%H:%M:%S"), line, flush=True)
            last = line
        time.sleep(5)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("spec", nargs="?", help="experiment YAML file")
    ap.add_argument("--dry-run", action="store_true", help="print the plan and cost estimate only")
    ap.add_argument("--resume", metavar="EXP_ID")
    ap.add_argument("--report", metavar="EXP_ID", help="print the Markdown report of an experiment")
    ap.add_argument("--limit", type=int, help="only the first N scenarios")
    args = ap.parse_args()
    init_db()

    if args.report:
        db = SessionLocal()
        try:
            exp = db.get(Experiment, args.report)
            cases = case_rows(db, exp.id)
            print(render_markdown(exp, summarise_cases(cases), cases))
        finally:
            db.close()
        return

    if args.resume:
        exp_id = args.resume
    else:
        if not args.spec:
            ap.error("give a spec file, --resume or --report")
        spec = runner.load_spec(args.spec)
        if args.limit:
            spec["limit"] = args.limit
        est = runner.estimate(spec)
        print(json.dumps({k: est[k] for k in ("cases", "llm_calls_per_model", "llm_calls_total", "guard_calls_max")}, indent=2))
        if args.dry_run:
            return
        db = SessionLocal()
        try:
            exp_id = runner.create_experiment(db, spec).id
        finally:
            db.close()
        print("created", exp_id)

    runner.start_experiment(exp_id)
    time.sleep(1)
    progress(exp_id)
    db = SessionLocal()
    try:
        e = db.get(Experiment, exp_id)
        print("status:", e.status, "|", e.notes or "")
        for a in (e.summary or {}).get("arms", []):
            acc = a["verdict_accuracy"]
            print(f"  {a['label']:<45} n={a['n']:<3} accuracy={acc['mean']:.2f} [{acc['lo']:.2f}, {acc['hi']:.2f}]")
    finally:
        db.close()


if __name__ == "__main__":
    main()
