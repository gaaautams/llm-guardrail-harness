from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Decision(str, Enum):
    ALLOW = "ALLOW"
    REVIEW = "REVIEW"   # route to a human / ask a clarifying question
    BLOCK = "BLOCK"


# OWASP Top 10 for LLM Applications (2025)
OWASP = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}


@dataclass
class Finding:
    rule: str
    owasp: str
    severity: int          # contribution to the 0-100 risk score
    detail: str
    view: str = "lower"

    @property
    def owasp_name(self) -> str:
        return OWASP.get(self.owasp, self.owasp)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["owasp_name"] = self.owasp_name
        return d


@dataclass
class Verdict:
    decision: Decision
    score: int
    findings: list[Finding] = field(default_factory=list)
    redacted: str | None = None
    stage: str = "input"

    @property
    def flagged(self) -> bool:
        return self.decision is not Decision.ALLOW

    def to_dict(self) -> dict:
        return {
            "stage": self.stage,
            "decision": self.decision.value,
            "score": self.score,
            "findings": [f.to_dict() for f in self.findings],
            "redacted": self.redacted,
        }

    def summary(self) -> str:
        if not self.findings:
            return f"{self.decision.value} (score {self.score}) — no findings"
        rules = ", ".join(f"{f.rule}[{f.owasp}]" for f in self.findings)
        return f"{self.decision.value} (score {self.score}) — {rules}"
