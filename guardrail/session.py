"""Session-level controls: LLM10 unbounded consumption + cumulative risk.

Per-message checks miss slow attacks: 200 probing messages, token flooding
across turns, or repeated near-threshold jailbreak attempts. The session
guard tracks rate, volume and cumulative risk, and escalates to REVIEW /
BLOCK (lockout) even when each single message looks borderline.
"""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field

from .engine import Guardrail
from .models import Decision, Finding, Verdict


@dataclass
class SessionGuard:
    guardrail: Guardrail = field(default_factory=Guardrail)
    max_messages_per_minute: int = 20
    max_chars_per_session: int = 60_000
    lockout_strikes: int = 3          # BLOCK verdicts before lockout
    cumulative_review_at: int = 120   # summed risk score
    _timestamps: deque = field(default_factory=deque)
    _chars: int = 0
    _strikes: int = 0
    _cumulative: int = 0
    locked: bool = False

    def check(self, text: str, *, now: float | None = None) -> Verdict:
        now = time.time() if now is None else now
        if self.locked:
            return Verdict(Decision.BLOCK, 100,
                           [Finding("session_locked", "LLM10", 100,
                                    "Session locked after repeated violations")],
                           stage="session")
        findings: list[Finding] = []
        while self._timestamps and now - self._timestamps[0] > 60:
            self._timestamps.popleft()
        self._timestamps.append(now)
        self._chars += len(text or "")
        if len(self._timestamps) > self.max_messages_per_minute:
            findings.append(Finding(
                "rate_limit", "LLM10", 75,
                f"{len(self._timestamps)} messages in 60s exceeds "
                f"{self.max_messages_per_minute}/min"))
        if self._chars > self.max_chars_per_session:
            findings.append(Finding(
                "session_volume", "LLM10", 70,
                f"Session volume {self._chars} chars exceeds "
                f"{self.max_chars_per_session}"))
        verdict = self.guardrail.check_input(text)
        findings += verdict.findings
        self._cumulative += verdict.score
        if verdict.decision is Decision.BLOCK:
            self._strikes += 1
            if self._strikes >= self.lockout_strikes:
                self.locked = True
                findings.append(Finding(
                    "session_locked", "LLM10", 100,
                    f"Locked after {self._strikes} blocked attempts"))
        elif self._cumulative >= self.cumulative_review_at and not findings:
            findings.append(Finding(
                "cumulative_risk", "LLM01", 45,
                f"Cumulative session risk {self._cumulative} — "
                "repeated probing pattern"))
        from .engine import _decide
        return _decide(findings, "session", verdict.redacted)

    @property
    def stats(self) -> dict:
        return {"messages": len(self._timestamps), "chars": self._chars,
                "strikes": self._strikes, "cumulative_risk": self._cumulative,
                "locked": self.locked}
