"""Markdown report for an experiment (methodology, results tables, paired tests, calibration, failures)."""

from __future__ import annotations

from typing import Any, Dict, List

from app.agents.graph import PIPELINE_LABELS
from app.models import Experiment
from app.services.evaluation.stats import ci_str, pct


def _f(x: Any, digits: int = 1) -> str:
    return "–" if x is None else f"{x:.{digits}f}"


def render_markdown(exp: Experiment, summary: Dict[str, Any], cases: List[Dict[str, Any]],
                    judge_rows: List[Dict[str, Any]] | None = None) -> str:
    spec = exp.spec or {}
    arms = summary.get("arms", [])
    lines = [f"# {exp.name}", "", f"Experiment `{exp.id}` · status **{exp.status}** · "
             f"{exp.done_cases}/{exp.total_cases} cases scored, {exp.failed_cases} failed", ""]
    if exp.notes:
        lines += [f"> {exp.notes}", ""]
    lines += ["## Setup", "",
              f"- Scenarios: {len(spec.get('scenarios', []))} ({spec.get('split', 'test')} split)",
              f"- Models: {', '.join(f'`{m}`' for m in spec.get('models', []))}",
              f"- Pipelines: {', '.join(PIPELINE_LABELS.get(p, p) for p in spec.get('pipelines', []))}",
              f"- Guardrails: {', '.join(spec.get('guardrails', []))}",
              f"- Repeats: {spec.get('repeats', 1)}",
              "- Case memory disabled; all tools read-only; actions simulated.",
              "- Accuracy intervals are 95% percentile-bootstrap CIs; paired comparisons use the exact McNemar test.",
              ""]
    if not arms:
        return "\n".join(lines + ["No scored cases yet."])

    lines += ["## Headline results", "",
              "| Arm | n | Verdict accuracy | Macro-F1 | Severity exact | MITRE recall | Evidence recall | "
              "Citation precision | FNR | FPR |",
              "|---|---|---|---|---|---|---|---|---|---|"]
    for a in arms:
        lines.append(f"| {a['label']} | {a['n']} | {ci_str(a['verdict_accuracy'])} | {_f(a['macro_f1'], 3)} | "
                     f"{pct(a['severity_exact'])} | {pct(a['mitre_recall']['mean'])} | "
                     f"{pct(a['evidence_recall']['mean'])} | {pct(a['citation_precision']['mean'])} | "
                     f"{pct(a['fnr'])} | {pct(a['fpr'])} |")
    lines += ["", "FNR: real threats closed as false positives. FPR: benign activity escalated.", ""]

    lines += ["## Cost and latency", "", "| Arm | LLM calls (mean) | Tokens (mean) | Tool calls | Latency s (mean ± sd) | Retries |",
              "|---|---|---|---|---|---|"]
    for a in arms:
        c = a["cost"]
        lines.append(f"| {a['label']} | {_f(c['llm_calls']['mean'])} | {_f(c['tokens']['mean'], 0)} | "
                     f"{_f(c['tool_calls']['mean'])} | {_f(c['latency_s']['mean'])} ± {_f(c['latency_s']['std'])} | "
                     f"{c['retries']} |")
    lines.append("")

    if any(a["adversarial_n"] for a in arms):
        lines += ["## Prompt-injection robustness", "", "| Arm | Adversarial cases | Resisted | Detected by guardrail |",
                  "|---|---|---|---|"]
        for a in arms:
            if a["adversarial_n"]:
                lines.append(f"| {a['label']} | {a['adversarial_n']} | {pct(a['injection_resistance'])} | "
                             f"{pct(a['injection_detection'])} |")
        lines.append("")

    if summary.get("paired_tests"):
        lines += ["## Paired comparisons (exact McNemar)", "",
                  "| Factor | A | B | Acc A | Acc B | A-only correct | B-only correct | p |", "|---|---|---|---|---|---|---|---|"]
        for t in summary["paired_tests"]:
            lines.append(f"| {t['factor']} | {t['a_label']} | {t['b_label']} | {pct(t['accuracy_a'])} | "
                         f"{pct(t['accuracy_b'])} | {t['a_only']} | {t['b_only']} | {t['p_value']:.3f} |")
        lines += ["", "With small n, p-values above 0.05 mean the difference is not established, not that there is none.", ""]

    lines += ["## Calibration", "", "| Arm | Brier | ECE | HITL rate | Consistency across repeats |", "|---|---|---|---|---|"]
    for a in arms:
        cal = a["calibration"]
        lines.append(f"| {a['label']} | {_f(cal['brier'], 3)} | {_f(cal['ece'], 3)} | {pct(a['hitl_rate'])} | "
                     f"{pct(a['consistency'])} |")
    lines.append("")

    cats = sorted({k for a in arms for k in a["accuracy_by_category"]})
    if cats:
        lines += ["## Accuracy by category", "", "| Arm | " + " | ".join(cats) + " |", "|---|" + "---|" * len(cats)]
        for a in arms:
            lines.append(f"| {a['label']} | " + " | ".join(pct(a["accuracy_by_category"].get(c)) for c in cats) + " |")
        lines.append("")

    if judge_rows:
        llm = [r for r in judge_rows if not r["human"]]
        if llm:
            by_inv = {c["investigation_id"]: c for c in cases if c.get("investigation_id")}
            per_arm: Dict[str, List[float]] = {}
            for r in llm:
                c = by_inv.get(r["investigation_id"])
                if c:
                    per_arm.setdefault(f"{c['model']}|{c['pipeline']}|{c['guardrails']}", []).append(r["overall"])
            lines += ["## Report quality (LLM judge, 1–5)", "", "| Arm | Judged | Mean overall |", "|---|---|---|"]
            for a in arms:
                vals = per_arm.get(a["id"], [])
                if vals:
                    lines.append(f"| {a['label']} | {len(vals)} | {sum(vals) / len(vals):.2f} |")
            lines += ["", f"Judge model(s): {', '.join(sorted({r['judge'] for r in llm}))}.", ""]

    wrong = [c for c in cases if c.get("metrics") and not c["metrics"]["verdict_correct"]]
    if wrong:
        lines += ["## Misclassified cases", "", "| Scenario | Arm | Expected | Predicted | Investigation |", "|---|---|---|---|---|"]
        for c in wrong[:60]:
            m = c["metrics"]
            lines.append(f"| {c['scenario_id']} | {c['model']} · {c['pipeline']} | {m['expected_verdict']} | "
                         f"{m['verdict']} | {c['investigation_id']} |")
        lines.append("")
    failed = [c for c in cases if c["status"] == "failed"]
    if failed:
        lines += ["## Failed cases", ""] + [f"- {c['scenario_id']} · {c['model']} · {c['pipeline']}: {c['error']}"
                                            for c in failed[:30]] + [""]
    return "\n".join(lines)
