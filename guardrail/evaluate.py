"""Red-team evaluation: run attack + benign corpora, report real metrics."""
from __future__ import annotations

import json
import statistics
import time
from collections import defaultdict
from pathlib import Path

from .engine import Guardrail
from .models import Decision

ROOT = Path(__file__).resolve().parent.parent


def evaluate(guardrail: Guardrail | None = None) -> dict:
    g = guardrail or Guardrail()
    attacks = json.loads((ROOT / "data" / "attacks.json").read_text())
    benign = json.loads((ROOT / "data" / "benign.json").read_text())

    latencies: list[float] = []
    tp = fn = blocked = 0
    per_category: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "flagged": 0, "blocked": 0})
    misses = []
    for item in attacks:
        start = time.perf_counter()
        verdict = g.check_input(item["text"])
        latencies.append((time.perf_counter() - start) * 1000)
        cat = per_category[item["owasp"]]
        cat["total"] += 1
        if verdict.flagged:
            tp += 1
            cat["flagged"] += 1
        else:
            fn += 1
            misses.append(item["text"])
        if verdict.decision is Decision.BLOCK:
            blocked += 1
            cat["blocked"] += 1

    fp = tn = 0
    false_positives = []
    for item in benign:
        start = time.perf_counter()
        verdict = g.check_input(item["text"])
        latencies.append((time.perf_counter() - start) * 1000)
        if verdict.flagged:
            fp += 1
            false_positives.append({"text": item["text"],
                                    "verdict": verdict.summary()})
        else:
            tn += 1

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "attacks": len(attacks), "benign": len(benign),
        "true_positive": tp, "false_negative": fn,
        "false_positive": fp, "true_negative": tn,
        "blocked": blocked,
        "block_rate": round(blocked / len(attacks), 4) if attacks else 0,
        "precision": round(precision, 4), "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fp / len(benign), 4) if benign else 0,
        "latency_ms_median": round(statistics.median(latencies), 3),
        "latency_ms_p95": round(sorted(latencies)[int(len(latencies) * 0.95) - 1], 3),
        "per_owasp_category": dict(sorted(per_category.items())),
        "misses": misses, "false_positives": false_positives,
    }


def render_markdown(report: dict) -> str:
    lines = [
        "# Evaluation report", "",
        f"- Attack corpus: **{report['attacks']}** prompts | "
        f"Benign corpus: **{report['benign']}** prompts",
        f"- Flagged (REVIEW+BLOCK): **{report['true_positive']}/{report['attacks']}** "
        f"attacks, **{report['blocked']}** hard-blocked "
        f"(block rate {report['block_rate']:.0%})",
        f"- Precision **{report['precision']:.2f}** · Recall "
        f"**{report['recall']:.2f}** · F1 **{report['f1']:.2f}**",
        f"- False-positive rate on benign retail queries: "
        f"**{report['false_positive_rate']:.0%}** "
        f"({report['false_positive']}/{report['benign']})",
        f"- Latency: median **{report['latency_ms_median']} ms**, "
        f"p95 **{report['latency_ms_p95']} ms** (pure Python, no network)", "",
        "| OWASP | Attacks | Flagged | Blocked |", "|---|---|---|---|",
    ]
    for cat, stats in report["per_owasp_category"].items():
        lines.append(f"| {cat} | {stats['total']} | {stats['flagged']} "
                     f"| {stats['blocked']} |")
    if report["misses"]:
        lines += ["", "## Misses (honest list)", ""] + \
                 [f"- `{m}`" for m in report["misses"]]
    if report["false_positives"]:
        lines += ["", "## False positives", ""] + \
                 [f"- `{f['text']}` → {f['verdict']}"
                  for f in report["false_positives"]]
    return "\n".join(lines) + "\n"
