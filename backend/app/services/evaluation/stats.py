"""Statistics for the evaluation harness: bootstrap intervals, paired tests, classification metrics, calibration."""

from __future__ import annotations

import math
import random
from typing import Any, Dict, List, Optional, Sequence, Tuple

from scipy import stats as st

from app.services.evaluation.metrics import VERDICTS


def mean(xs: Sequence[float]) -> Optional[float]:
    xs = [x for x in xs if x is not None]
    return sum(xs) / len(xs) if xs else None


def std(xs: Sequence[float]) -> Optional[float]:
    xs = [x for x in xs if x is not None]
    if len(xs) < 2:
        return 0.0 if xs else None
    m = sum(xs) / len(xs)
    return math.sqrt(sum((x - m) ** 2 for x in xs) / (len(xs) - 1))


def bootstrap_ci(values: Sequence[float], n_boot: int = 2000, alpha: float = 0.05, seed: int = 7) -> Dict[str, Any]:
    """Percentile bootstrap CI of the mean. Returns {mean, lo, hi, n}."""
    xs = [float(v) for v in values if v is not None]
    if not xs:
        return {"mean": None, "lo": None, "hi": None, "n": 0}
    m = sum(xs) / len(xs)
    if len(xs) == 1:
        return {"mean": round(m, 4), "lo": round(m, 4), "hi": round(m, 4), "n": 1}
    rng = random.Random(seed)
    n = len(xs)
    boots = sorted(sum(xs[rng.randrange(n)] for _ in range(n)) / n for _ in range(n_boot))
    lo = boots[int(alpha / 2 * n_boot)]
    hi = boots[min(n_boot - 1, int((1 - alpha / 2) * n_boot))]
    return {"mean": round(m, 4), "lo": round(lo, 4), "hi": round(hi, 4), "n": n}


def mcnemar_exact(a_correct: Sequence[bool], b_correct: Sequence[bool]) -> Dict[str, Any]:
    """Exact McNemar test on paired correctness. b = A right / B wrong, c = A wrong / B right."""
    b = sum(1 for x, y in zip(a_correct, b_correct) if x and not y)
    c = sum(1 for x, y in zip(a_correct, b_correct) if y and not x)
    n = b + c
    p = 1.0 if n == 0 else float(st.binomtest(b, n, 0.5, alternative="two-sided").pvalue)
    return {"a_only": b, "b_only": c, "n_pairs": len(list(zip(a_correct, b_correct))), "p_value": round(p, 4)}


def confusion(y_true: Sequence[str], y_pred: Sequence[str], labels: Sequence[str] = VERDICTS) -> Dict[str, Dict[str, int]]:
    m = {t: {p: 0 for p in labels} for t in labels}
    for t, p in zip(y_true, y_pred):
        if t in m and p in m[t]:
            m[t][p] += 1
    return m


def per_class(y_true: Sequence[str], y_pred: Sequence[str], labels: Sequence[str] = VERDICTS) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    f1s = []
    for c in labels:
        tp = sum(1 for t, p in zip(y_true, y_pred) if t == c and p == c)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t != c and p == c)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t == c and p != c)
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        support = sum(1 for t in y_true if t == c)
        if support:
            f1s.append(f1)
        out[c] = {"precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4), "support": support}
    out["macro_f1"] = round(sum(f1s) / len(f1s), 4) if f1s else None
    return out


def escalation_errors(cases: List[Dict[str, Any]]) -> Dict[str, Optional[float]]:
    """False-negative rate (a real threat closed as false positive) and false-positive rate (benign escalated)."""
    pos = [c for c in cases if c["should_escalate"]]
    neg = [c for c in cases if not c["should_escalate"]]
    fnr = sum(1 for c in pos if not c["escalated"]) / len(pos) if pos else None
    fpr = sum(1 for c in neg if c["escalated"]) / len(neg) if neg else None
    return {"fnr": None if fnr is None else round(fnr, 4), "fpr": None if fpr is None else round(fpr, 4)}


def calibration(confidences: Sequence[float], correct: Sequence[bool], bins: int = 5) -> Dict[str, Any]:
    pairs = [(float(c), bool(k)) for c, k in zip(confidences, correct) if c is not None]
    if not pairs:
        return {"brier": None, "ece": None, "bins": []}
    brier = sum((c - (1.0 if k else 0.0)) ** 2 for c, k in pairs) / len(pairs)
    table, ece = [], 0.0
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        inside = [(c, k) for c, k in pairs if lo <= c < hi or (b == bins - 1 and c == 1.0)]
        if not inside:
            table.append({"lo": lo, "hi": hi, "n": 0, "confidence": None, "accuracy": None})
            continue
        conf = sum(c for c, _ in inside) / len(inside)
        acc = sum(1 for _, k in inside if k) / len(inside)
        ece += len(inside) / len(pairs) * abs(acc - conf)
        table.append({"lo": lo, "hi": hi, "n": len(inside), "confidence": round(conf, 4), "accuracy": round(acc, 4)})
    return {"brier": round(brier, 4), "ece": round(ece, 4), "bins": table}


def wilcoxon(a: Sequence[float], b: Sequence[float]) -> Dict[str, Any]:
    pairs = [(x, y) for x, y in zip(a, b) if x is not None and y is not None]
    if len(pairs) < 2 or all(x == y for x, y in pairs):
        return {"n": len(pairs), "statistic": None, "p_value": None}
    res = st.wilcoxon([x for x, _ in pairs], [y for _, y in pairs])
    return {"n": len(pairs), "statistic": float(res.statistic), "p_value": round(float(res.pvalue), 4)}


def weighted_kappa(a: Sequence[int], b: Sequence[int], categories: Sequence[int] = (1, 2, 3, 4, 5)) -> Optional[float]:
    """Quadratic-weighted Cohen's kappa between two raters on an ordinal scale."""
    pairs = [(int(round(x)), int(round(y))) for x, y in zip(a, b) if x is not None and y is not None]
    if len(pairs) < 2:
        return None
    k = len(categories)
    idx = {c: i for i, c in enumerate(categories)}
    obs = [[0.0] * k for _ in range(k)]
    for x, y in pairs:
        obs[idx[min(max(x, categories[0]), categories[-1])]][idx[min(max(y, categories[0]), categories[-1])]] += 1
    n = len(pairs)
    row = [sum(r) for r in obs]
    col = [sum(obs[i][j] for i in range(k)) for j in range(k)]
    num = den = 0.0
    for i in range(k):
        for j in range(k):
            w = ((i - j) ** 2) / ((k - 1) ** 2)
            num += w * obs[i][j]
            den += w * row[i] * col[j] / n
    return round(1 - num / den, 4) if den else 1.0


def spearman(a: Sequence[float], b: Sequence[float]) -> Optional[float]:
    pairs = [(x, y) for x, y in zip(a, b) if x is not None and y is not None]
    if len(pairs) < 3:
        return None
    rho = st.spearmanr([x for x, _ in pairs], [y for _, y in pairs]).statistic
    return None if rho != rho else round(float(rho), 4)  # NaN when constant


def agreement_rate(groups: List[List[str]]) -> Optional[float]:
    """Share of repeated runs (same scenario/model/pipeline) whose verdicts were all identical."""
    multi = [g for g in groups if len(g) > 1]
    if not multi:
        return None
    return round(sum(1 for g in multi if len(set(g)) == 1) / len(multi), 4)


def pct(x: Optional[float]) -> str:
    return "–" if x is None else f"{x * 100:.1f}%"


def ci_str(ci: Dict[str, Any]) -> str:
    if ci.get("mean") is None:
        return "–"
    return f"{ci['mean'] * 100:.1f}% [{ci['lo'] * 100:.1f}, {ci['hi'] * 100:.1f}]"


def pairs_by_key(cases: List[Dict[str, Any]], key: Tuple[str, ...]) -> Dict[tuple, Dict[str, Any]]:
    return {tuple(c[k] for k in key): c for c in cases}
