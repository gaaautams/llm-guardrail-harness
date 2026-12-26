#!/usr/bin/env python3
"""LLM Guardrail Harness CLI.

  python3 main.py demo                 retail assistant pipeline demo
  python3 main.py eval                 red-team corpus -> metrics + report
  python3 main.py scan "text"          check one user input
  python3 main.py scan-output "text"   check one model output
  python3 main.py dashboard            demo + HTML audit dashboard
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from guardrail import Guardrail
from guardrail.demo import run_demo
from guardrail.dashboard import build_dashboard
from guardrail.evaluate import evaluate, render_markdown

ROOT = Path(__file__).resolve().parent


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else "demo"
    g = Guardrail()
    if cmd == "demo":
        run_demo(str(ROOT / "reports" / "audit.jsonl"))
    elif cmd == "eval":
        report = evaluate(g)
        (ROOT / "reports").mkdir(exist_ok=True)
        (ROOT / "reports" / "eval_report.json").write_text(
            json.dumps(report, indent=2))
        md = render_markdown(report)
        (ROOT / "reports" / "eval_report.md").write_text(md)
        print(md)
    elif cmd == "dashboard":
        run_demo(str(ROOT / "reports" / "audit.jsonl"))
        print(f"Dashboard: {build_dashboard()}")
    elif cmd in {"scan", "scan-output"}:
        text = " ".join(argv[2:]) or input("Text: ")
        verdict = g.check_input(text) if cmd == "scan" else g.check_output(text)
        print(json.dumps(verdict.to_dict(), indent=2))
        return 0 if verdict.decision.value == "ALLOW" else 2
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
