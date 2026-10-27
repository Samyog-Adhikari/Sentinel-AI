"""Stop condition evaluators for active tool runs."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import ClassVar

from sentinel_ai.evidence.redaction import RedactionEngine


@dataclass
class StopConditionResult:
    """Outcome of evaluating stop conditions on tool execution output."""

    triggered: bool
    category: str = ""  # out_of_scope, pii, limit_breach
    reason: str = ""


class StopConditionEvaluator:
    """Monitors tool output for safety violations and triggers pauses."""

    _redaction_engine: ClassVar[RedactionEngine] = RedactionEngine()

    @classmethod
    def evaluate(
        cls,
        stdout: str,
        stderr: str,
        *,
        out_of_scope_patterns: list[str] | None = None,
    ) -> StopConditionResult:
        """Inspect tool output and determine if execution must halt."""
        combined = f"{stdout}\n{stderr}"

        # 1. Out-of-scope discovery
        patterns = (out_of_scope_patterns or []) + [
            r"169\.254\.\d+\.\d+",
            r"127\.0\.0\.\d+",
            r"localhost",
            r"\.internal\b",
        ]
        for pat in patterns:
            if re.search(pat, combined):
                return StopConditionResult(
                    triggered=True,
                    category="out_of_scope",
                    reason=(
                        f"Tool output references out-of-scope or private "
                        f"address pattern '{pat}'."
                    ),
                )

        # 2. PII / Confidential data discovery in output
        redact_res = cls._redaction_engine.redact(combined)
        pii_keys = [k for k in ("ssn", "phone", "email") if k in redact_res.pattern_counts]
        if pii_keys:
            return StopConditionResult(
                triggered=True,
                category="pii",
                reason=f"Tool output contains third-party PII ({', '.join(pii_keys)}).",
            )

        # 3. Limit breach (WAF / Rate limit / Error storm)
        if "429 Too Many Requests" in combined or "Rate limit exceeded" in combined:
            return StopConditionResult(
                triggered=True,
                category="limit_breach",
                reason="Target responded with HTTP 429 Rate Limit Exceeded.",
            )

        return StopConditionResult(triggered=False)
