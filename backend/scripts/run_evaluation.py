"""Headless comparative benchmark runner (Objective 8).

Runs every selected architecture on every labeled scenario using the LLM configured in
backend/.env, stores results in SQLite (visible in the dashboard's Evaluation Lab), and writes
the Markdown Evaluation Report to docs/EVALUATION_REPORT.md.

Usage (from the backend/ folder):
    python scripts/run_evaluation.py                       # all 4 configurations x 15 scenarios
    python scripts/run_evaluation.py --delay 20            # pause 20 s between cases (free-tier limits)
    python scripts/run_evaluation.py --configs multi_agent single_agent --scenarios SCN-BF-01 SCN-BN-02
    python scripts/run_evaluation.py --report-only BENCH-1234ABCD   # re-render an existing run
    python scripts/run_evaluation.py --combine BENCH-AAAA:single_prompt,single_agent BENCH-BBBB:multi_agent
        # one report from several runs (e.g. when a free-tier quota split the benchmark across days);
        # the same configuration may come from several runs as long as no scenario repeats
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from types import SimpleNamespace

BACKEND_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_ROOT))

from app.data.seed_data import seed_alerts_in_db  # noqa: E402
from app.database import SessionLocal, init_db  # noqa: E402
from app.llm_provider import get_llm_status  # noqa: E402
from app.models import EvaluationRun  # noqa: E402
from app.rag.knowledge_base import get_knowledge_base  # noqa: E402
from app.services.evaluation_report import render_evaluation_report_markdown  # noqa: E402
from app.services.evaluation_service import (  # noqa: E402
    _aggregate_metrics,
    create_evaluation_run,
    run_evaluation_cases,
)

ALL_CONFIGS = ["single_prompt", "single_agent", "multi_agent_no_critic", "multi_agent"]
DEFAULT_REPORT = BACKEND_ROOT.parent / "docs" / "EVALUATION_REPORT.md"


def write_report(run_id: str, out_path: Path) -> None:
    db = SessionLocal()
    try:
        run = db.get(EvaluationRun, run_id)
        if not run:
            sys.exit(f"Evaluation run {run_id} not found.")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(render_evaluation_report_markdown(run), encoding="utf-8")
        print(f"Report written to {out_path}")
    finally:
        db.close()


def write_combined_report(specs: list[str], out_path: Path) -> None:
    """Merge chosen configurations from several runs into one report (nothing is re-run or estimated)."""
    db = SessionLocal()
    try:
        cases, configs, run_ids, models, scenarios = [], [], [], set(), []
        seen: set[tuple[str, str]] = set()
        for spec in specs:
            run_id, _, cfg_part = spec.partition(":")
            run = db.get(EvaluationRun, run_id)
            if not run:
                sys.exit(f"Evaluation run {run_id} not found.")
            wanted = [c for c in cfg_part.split(",") if c] or list(run.configurations or [])
            run_ids.append(f"{run_id} ({', '.join(wanted)})")
            models.add(f"{run.llm_provider}/{run.llm_model}")
            for sid in run.scenario_ids or []:
                if sid not in scenarios:
                    scenarios.append(sid)
            for cfg in wanted:
                if cfg not in configs:
                    configs.append(cfg)
                for r in run.case_results:
                    if r.configuration != cfg:
                        continue
                    if (cfg, r.scenario_id) in seen:
                        sys.exit(f"{cfg}/{r.scenario_id} appears in more than one run; pick one.")
                    seen.add((cfg, r.scenario_id))
                    cases.append(r)
        configs.sort(key=lambda c: ALL_CONFIGS.index(c) if c in ALL_CONFIGS else 99)
        metrics = _aggregate_metrics(cases, configs)
        metrics["failed_cases"] = []
        # Plain object (not an ORM row) so nothing about the stored runs is touched
        combined = SimpleNamespace(
            id="COMBINED",
            name="Combined benchmark from runs: " + "; ".join(run_ids),
            status="completed",
            llm_provider=" + ".join(sorted(m.split("/", 1)[0] for m in models)),
            llm_model=" + ".join(sorted(m.split("/", 1)[1] for m in models)),
            configurations=configs,
            scenario_ids=scenarios,
            total_cases=len(cases),
            completed_cases=len(cases),
            summary_metrics=metrics,
            started_at=None,
            case_results=cases,
        )
        md = render_evaluation_report_markdown(combined)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(md, encoding="utf-8")
        print(f"Combined report ({len(cases)} cases) written to {out_path}")
    finally:
        db.close()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--configs", nargs="+", default=ALL_CONFIGS, choices=ALL_CONFIGS)
    ap.add_argument("--scenarios", nargs="*", default=None, help="Scenario IDs (default: all 15)")
    ap.add_argument("--delay", type=float, default=None, help="Seconds to pause between cases")
    ap.add_argument("--attempts", type=int, default=None, help="Attempts per case before marking it failed")
    ap.add_argument("--name", default="Full Comparative Benchmark (15 scenarios)")
    ap.add_argument("--out", type=Path, default=DEFAULT_REPORT)
    ap.add_argument("--report-only", metavar="RUN_ID", help="Only render the report for an existing run")
    ap.add_argument("--combine", nargs="+", metavar="RUN_ID[:cfg,cfg]",
                    help="Render one report from chosen configurations of several existing runs")
    args = ap.parse_args()

    init_db()
    db = SessionLocal()
    try:
        seed_alerts_in_db(db, force_reset=False)
    finally:
        db.close()

    if args.combine:
        write_combined_report(args.combine, args.out)
        return

    if args.report_only:
        write_report(args.report_only, args.out)
        return

    llm = get_llm_status()
    if not llm["key_configured"]:
        sys.exit(f"LLM provider '{llm['provider']}' has no API key. Set it in backend/.env first.")
    get_knowledge_base(allow_model_download=False)

    db = SessionLocal()
    try:
        run, alert_ids = create_evaluation_run(db, args.name, args.configs, args.scenarios)
        run_id = run.id
    finally:
        db.close()

    print(f"Run {run_id}: {len(alert_ids)} scenarios x {len(args.configs)} configs using {llm['provider']}/{llm['model']}")
    t0 = time.time()

    def progress(done, total, cfg, sid, err):
        status = "FAILED: " + err[:90] if err else "ok"
        print(f"[{done:>3}/{total}] {cfg:<22} {sid:<10} {status}  ({time.time() - t0:.0f}s elapsed)", flush=True)

    metrics = run_evaluation_cases(
        run_id, alert_ids, args.configs, max_attempts=args.attempts, case_delay_sec=args.delay,
        progress_callback=progress,
    )
    print("\nVerdict accuracy by configuration:")
    for cfg, m in metrics["by_configuration"].items():
        print(f"  {cfg:<22} {m.get('verdict_accuracy_pct', 'n/a')}%  ({m.get('cases_evaluated', 0)} cases)")
    if metrics.get("failed_cases"):
        print(f"  {len(metrics['failed_cases'])} case(s) failed and were excluded.")
    write_report(run_id, args.out)


if __name__ == "__main__":
    main()
