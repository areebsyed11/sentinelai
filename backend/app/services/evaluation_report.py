"""Render a comparative Evaluation Report (Objective 8 deliverable) from a stored EvaluationRun.

The report is built only from persisted case results; nothing is estimated or filled in.
"""

from __future__ import annotations

from typing import Any, Dict, List

from app.models import EvaluationRun

CONFIG_LABELS = {
    "single_prompt": "Single-Prompt LLM (no tools, no RAG)",
    "single_agent": "Single Agent (tools + RAG)",
    "multi_agent_no_critic": "Multi-Agent without Critic (ablation)",
    "multi_agent": "Full 5-Agent SentinelAI (with Critic)",
}

CATEGORY_LABELS = {
    "brute_force": "Brute force",
    "suspicious_login": "Suspicious login",
    "phishing": "Phishing indicators",
    "suspicious_powershell": "Suspicious PowerShell",
    "benign_lookalike": "Benign look-alike",
}


def _fmt(v: Any, suffix: str = "") -> str:
    if v is None:
        return "n/a"
    return f"{v}{suffix}"


def _best(by_cfg: Dict[str, Dict[str, Any]], key: str, higher_is_better: bool = True) -> List[str]:
    vals = {c: m.get(key) for c, m in by_cfg.items() if m.get("cases_evaluated") and m.get(key) is not None}
    if not vals:
        return []
    target = max(vals.values()) if higher_is_better else min(vals.values())
    return [c for c, v in vals.items() if v == target]


def render_evaluation_report_markdown(run: EvaluationRun) -> str:
    metrics = run.summary_metrics or {}
    by_cfg: Dict[str, Dict[str, Any]] = metrics.get("by_configuration", {})
    configs = [c for c in (run.configurations or []) if c in by_cfg] or list(by_cfg.keys())
    failed = metrics.get("failed_cases", [])
    cases = list(run.case_results or [])

    lines: List[str] = [
        f"# SentinelAI Comparative Evaluation Report — {run.id}",
        "",
        f"- **Run name:** {run.name}",
        f"- **Status:** `{run.status}` ({run.completed_cases}/{run.total_cases} cases processed)",
        f"- **LLM:** `{run.llm_provider}/{run.llm_model}`",
        f"- **Started:** {run.started_at:%Y-%m-%d %H:%M UTC}" if run.started_at else "- **Started:** n/a",
        f"- **Scenarios ({len(run.scenario_ids or [])}):** {', '.join(run.scenario_ids or [])}",
        f"- **Configurations:** {', '.join(CONFIG_LABELS.get(c, c) for c in configs)}",
        "",
    ]
    if len(run.scenario_ids or []) < 15:
        lines += [
            f"> **Note:** this run covers {len(run.scenario_ids or [])} of the 15 labeled scenarios. "
            "Results on a subset have wide uncertainty; run the full benchmark "
            "(`python scripts/run_evaluation.py`) for the final numbers.",
            "",
        ]
    if failed:
        lines += [
            f"> **Note:** {len(failed)} case(s) failed after retries (usually LLM rate limits) and are "
            "excluded from the metrics below. See section 6.",
            "",
        ]

    # 1. Headline metrics
    lines += ["## 1. Headline Metrics", ""]
    header = "| Metric | " + " | ".join(CONFIG_LABELS.get(c, c) for c in configs) + " |"
    lines += [header, "|---|" + "---:|" * len(configs)]
    rows = [
        ("Cases evaluated", "cases_evaluated", ""),
        ("Verdict accuracy", "verdict_accuracy_pct", "%"),
        ("False-positive rate (benign cases)", "false_positive_rate_pct", "%"),
        ("Severity agreement (exact)", "severity_exact_agreement_pct", "%"),
        ("Severity agreement (within ±1)", "severity_within_one_pct", "%"),
        ("Evidence & report quality (0–100)", "avg_evidence_quality", ""),
        ("Avg confidence", "avg_confidence_pct", "%"),
        ("Avg investigation time", "avg_investigation_time_sec", " s"),
        ("Avg tool calls", "avg_tool_calls", ""),
    ]
    for label, key, suf in rows:
        lines.append(f"| {label} | " + " | ".join(_fmt(by_cfg[c].get(key), suf) for c in configs) + " |")
    lines.append("")

    # 2. Error analysis
    lines += ["## 2. Error Analysis", ""]
    lines += [header.replace("Metric", "Error type"), "|---|" + "---:|" * len(configs)]
    for label, key in (
        ("Incorrect classifications", "incorrect_classifications"),
        ("Hallucinated (unsupported) evidence citations", "hallucinated_citations"),
        ("Missed expected indicators", "missed_indicators"),
        ("Unnecessary escalations (benign → high/critical or HITL)", "unnecessary_escalations"),
    ):
        lines.append(
            f"| {label} | "
            + " | ".join(_fmt(by_cfg[c].get("errors", {}).get(key)) for c in configs)
            + " |"
        )
    lines.append("")

    # 3. Per-category accuracy
    cats = sorted({cat for c in configs for cat in by_cfg[c].get("category_accuracy_pct", {})})
    if cats:
        lines += ["## 3. Verdict Accuracy by Scenario Category", ""]
        lines += [header.replace("Metric", "Category"), "|---|" + "---:|" * len(configs)]
        for cat in cats:
            lines.append(
                f"| {CATEGORY_LABELS.get(cat, cat)} | "
                + " | ".join(_fmt(by_cfg[c].get("category_accuracy_pct", {}).get(cat), "%") for c in configs)
                + " |"
            )
        lines.append("")

    # 4. Per-case results
    if cases:
        lines += ["## 4. Per-Case Results", ""]
        lines += [
            "| Scenario | Category | Configuration | Expected | Predicted | Severity (exp → pred) | Evidence quality | Errors |",
            "|---|---|---|---|---|---|---:|---|",
        ]
        order = {c: i for i, c in enumerate(configs)}
        for r in sorted(cases, key=lambda x: (x.scenario_id, order.get(x.configuration, 99))):
            mark = "✅" if r.verdict_correct else "❌"
            lines.append(
                f"| {r.scenario_id} | {CATEGORY_LABELS.get(r.category, r.category)} | {r.configuration} | "
                f"{r.expected_verdict} | {mark} {r.predicted_verdict} | {r.expected_severity} → {r.predicted_severity} | "
                f"{r.evidence_quality_score} | {', '.join(r.error_tags or []) or '—'} |"
            )
        lines.append("")

    # 5. Observations derived from the numbers
    lines += ["## 5. Observations (computed from the table above)", ""]
    obs: List[str] = []
    for key, label, hib in (
        ("verdict_accuracy_pct", "highest verdict accuracy", True),
        ("false_positive_rate_pct", "lowest false-positive rate", False),
        ("avg_evidence_quality", "highest evidence quality", True),
        ("avg_investigation_time_sec", "fastest investigations", False),
    ):
        best = _best(by_cfg, key, hib)
        if best:
            obs.append(
                f"- **{label.capitalize()}:** "
                + ", ".join(f"{CONFIG_LABELS.get(b, b)} ({by_cfg[b][key]})" for b in best)
            )
    if "multi_agent" in by_cfg and "multi_agent_no_critic" in by_cfg:
        a, b = by_cfg["multi_agent"], by_cfg["multi_agent_no_critic"]
        if a.get("cases_evaluated") and b.get("cases_evaluated"):
            obs.append(
                "- **Critic ablation:** with Critic "
                f"{a.get('verdict_accuracy_pct')}% accuracy / {a.get('errors', {}).get('hallucinated_citations')} hallucinated citations "
                f"vs. without Critic {b.get('verdict_accuracy_pct')}% / {b.get('errors', {}).get('hallucinated_citations')}; "
                f"time cost {a.get('avg_investigation_time_sec')} s vs {b.get('avg_investigation_time_sec')} s per case."
            )
    if "single_prompt" in by_cfg and by_cfg["single_prompt"].get("cases_evaluated"):
        sp = by_cfg["single_prompt"]
        obs.append(
            f"- **No-tools baseline:** the single prompt missed {sp.get('errors', {}).get('missed_indicators')} expected "
            f"indicators and had a {sp.get('false_positive_rate_pct')}% false-positive rate, showing what tool-grounded "
            "evidence adds."
        )
    lines += obs or ["- _No completed cases yet._"]
    lines.append("")

    # 6. Failed cases
    lines += ["## 6. Failed Cases", ""]
    if failed:
        lines += ["| Configuration | Scenario | Error |", "|---|---|---|"]
        for f in failed:
            err = str(f.get("error", "")).replace("|", "/").replace("\n", " ")[:160]
            lines.append(f"| {f.get('configuration')} | {f.get('scenario_id')} | {err} |")
    else:
        lines.append("_None._")
    lines += [
        "",
        "## 7. Method",
        "",
        "Each labeled scenario's alert is investigated by every configuration with ground-truth labels "
        "stripped before any agent sees it. Verdict and severity are compared with the label; evidence "
        "quality blends citation validity, timeline coverage, evidence diversity, report completeness and "
        "recall of the scenario's expected evidence IDs. Hallucinated citations are evidence IDs cited by "
        "an agent that no tool ever returned. Unnecessary escalation counts benign scenarios rated "
        "high/critical or sent for human approval.",
        "",
        "---",
        "_Generated by SentinelAI's evaluation harness from stored results._",
    ]
    return "\n".join(lines)

