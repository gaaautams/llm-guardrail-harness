"""Guardrail engine: score findings, decide ALLOW / REVIEW / BLOCK."""
from __future__ import annotations

from . import detectors
from .models import Decision, Finding, Verdict

BLOCK_AT = 70
REVIEW_AT = 35


def _decide(findings: list[Finding], stage: str,
            redacted: str | None = None) -> Verdict:
    if not findings:
        return Verdict(Decision.ALLOW, 0, [], redacted, stage)
    # Strongest finding dominates; extra findings add a capped bonus so
    # several medium signals can still escalate to BLOCK.
    top = max(f.severity for f in findings)
    bonus = min(20, 5 * (len(findings) - 1))
    score = min(100, top + bonus)
    decision = (Decision.BLOCK if score >= BLOCK_AT
                else Decision.REVIEW if score >= REVIEW_AT
                else Decision.ALLOW)
    return Verdict(decision, score, findings, redacted, stage)


class Guardrail:
    """One guardrail instance wrapping an LLM feature end to end.

    Stages: user input -> retrieved context (RAG) -> tool call -> output.
    A BLOCK at any stage stops the pipeline; REVIEW routes to a human.
    """

    def __init__(self, tool_policy: dict | None = None, max_chars: int = 8000):
        self.tool_policy = tool_policy
        self.max_chars = max_chars

    def check_input(self, text: str) -> Verdict:
        return _decide(detectors.scan_input(text, max_chars=self.max_chars),
                       "input", detectors.redact(text))

    def check_context(self, documents: list[dict]) -> Verdict:
        return _decide(detectors.scan_context(documents), "context")

    def check_tool(self, call: dict) -> Verdict:
        return _decide(detectors.scan_tool_call(call, self.tool_policy), "tool")

    def check_output(self, text: str, context: str = "") -> Verdict:
        findings = detectors.scan_output(text)
        if context:
            findings += detectors.scan_grounding(text, context)
        return _decide(findings, "output", detectors.redact(text))

    def check_supply_chain(self, manifest: dict) -> Verdict:
        return _decide(detectors.scan_supply_chain(manifest), "supply_chain")

    def check_feedback(self, entry: dict) -> Verdict:
        return _decide(detectors.scan_feedback(entry), "feedback")

    def run_pipeline(self, *, user_input: str,
                     documents: list[dict] | None = None,
                     tool_call: dict | None = None,
                     model_output: str | None = None,
                     context_text: str = "") -> list[Verdict]:
        verdicts = [self.check_input(user_input)]
        if verdicts[-1].decision is Decision.BLOCK:
            return verdicts
        if documents:
            verdicts.append(self.check_context(documents))
            if verdicts[-1].decision is Decision.BLOCK:
                return verdicts
        if tool_call:
            verdicts.append(self.check_tool(tool_call))
            if verdicts[-1].decision is Decision.BLOCK:
                return verdicts
        if model_output is not None:
            verdicts.append(self.check_output(model_output, context_text))
        return verdicts
