"""Redaction engine for Sentinel AI evidence pipeline.

Built-in patterns cover:
- Bearer / Authorization tokens
- Session cookies (common names)
- API keys (AWS, GCP, generic)
- Passwords in URLs, JSON, form data
- Email addresses
- Phone numbers (international)
- National identifiers (SSN, etc.)

Researchers can add custom rules per project.

Every redaction produces a RedactionReport with counts and byte positions
so the researcher can audit what was removed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class RedactionMatch:
    """A single redacted secret occurrence."""

    pattern_name: str
    start: int
    end: int
    original_length: int
    replacement: str


@dataclass
class RedactionResult:
    """Complete result of running the redaction engine."""

    redacted_text: str
    matches: list[RedactionMatch] = field(default_factory=list)
    pattern_counts: dict[str, int] = field(default_factory=dict)
    total_redacted: int = 0


@dataclass
class RedactionPattern:
    """A named regex pattern for redaction."""

    name: str
    regex: re.Pattern[str]
    replacement: str = "[REDACTED:{name}]"
    group: int = 0  # which regex group to redact (0 = entire match)

    def __post_init__(self) -> None:
        # Resolve {name} placeholder in replacement
        self.replacement = self.replacement.replace("{name}", self.name)


# ── Built-in patterns ─────────────────────────────────────────────────

_BUILT_IN_PATTERNS: list[RedactionPattern] = [
    # Authorization headers
    RedactionPattern(
        name="bearer_token",
        regex=re.compile(
            r"(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)",
            re.IGNORECASE,
        ),
        replacement="\\1[REDACTED:bearer_token]",
        group=0,
    ),
    RedactionPattern(
        name="basic_auth",
        regex=re.compile(
            r"(Basic\s+)([A-Za-z0-9+/]+=*)",
            re.IGNORECASE,
        ),
        replacement="\\1[REDACTED:basic_auth]",
        group=0,
    ),
    # Session cookies (common names)
    RedactionPattern(
        name="session_cookie",
        regex=re.compile(
            r"((?:session_?id|sess_?token|jsessionid|phpsessid"
            r"|_session|sid|connect\.sid|auth_?token)\s*=\s*)"
            r"([^\s;,]+)",
            re.IGNORECASE,
        ),
        replacement="\\1[REDACTED:session_cookie]",
        group=0,
    ),
    # AWS access key
    RedactionPattern(
        name="aws_access_key",
        regex=re.compile(
            r"(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}",
        ),
        replacement="[REDACTED:aws_access_key]",
    ),
    # AWS secret key
    RedactionPattern(
        name="aws_secret_key",
        regex=re.compile(
            r"(?:aws_secret_access_key|secret_key)\s*[=:]\s*"
            r"([A-Za-z0-9/+=]{40})",
            re.IGNORECASE,
        ),
        replacement="[REDACTED:aws_secret_key]",
    ),
    # GCP service account key (private key)
    RedactionPattern(
        name="gcp_private_key",
        regex=re.compile(
            r"-----BEGIN (RSA |EC )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (RSA |EC )?PRIVATE KEY-----",
        ),
        replacement="[REDACTED:gcp_private_key]",
    ),
    # Generic API key patterns
    RedactionPattern(
        name="api_key",
        regex=re.compile(
            r"(api[_-]?key|apikey|x-api-key|access[_-]?token)"
            r"\s*[=:]\s*['\"]?([A-Za-z0-9\-._~]{20,})['\"]?",
            re.IGNORECASE,
        ),
        replacement="\\1=[REDACTED:api_key]",
        group=0,
    ),
    # Passwords in URLs
    RedactionPattern(
        name="password_url",
        regex=re.compile(
            r"(://[^:@]+:)([^@]+)(@)",
        ),
        replacement="\\1[REDACTED:password]\\3",
        group=0,
    ),
    # Passwords in JSON/form data
    RedactionPattern(
        name="password_field",
        regex=re.compile(
            r"([\"']?(?:password|passwd|pwd|pass|secret)"
            r"[\"']?\s*[=:]\s*[\"']?)([^\"',\s}{]+)",
            re.IGNORECASE,
        ),
        replacement="\\1[REDACTED:password]",
        group=0,
    ),
    # GCP API key
    RedactionPattern(
        name="gcp_api_key",
        regex=re.compile(
            r"AIza[0-9A-Za-z\-_]{35}",
        ),
        replacement="[REDACTED:gcp_api_key]",
    ),
    # Email addresses
    RedactionPattern(
        name="email",
        regex=re.compile(
            r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        ),
        replacement="[REDACTED:email]",
    ),
    # Phone numbers (international format with separators or parens)
    RedactionPattern(
        name="phone",
        regex=re.compile(
            r"(?<![0-9a-zA-Z])(?:\+?\d{1,3}[-.\s]?)?"
            r"(?:\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}|\(\d{3}\)\s*\d{3}[-.\s]?\d{4})"
            r"(?![0-9a-zA-Z])",
        ),
        replacement="[REDACTED:phone]",
    ),
    # US Social Security Number
    RedactionPattern(
        name="ssn",
        regex=re.compile(
            r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)",
        ),
        replacement="[REDACTED:ssn]",
    ),
    # Generic hex tokens (32+ chars, likely session tokens)
    RedactionPattern(
        name="hex_token",
        regex=re.compile(
            r"(?<![a-fA-F0-9])[a-fA-F0-9]{32,}(?![a-fA-F0-9])",
        ),
        replacement="[REDACTED:hex_token]",
    ),
]


class RedactionEngine:
    """Pattern-based redaction engine with built-in and custom rules.

    Usage::

        engine = RedactionEngine()
        engine.add_pattern(RedactionPattern(
            name="internal_ip",
            regex=re.compile(r"10\\.\\d+\\.\\d+\\.\\d+"),
            replacement="[REDACTED:internal_ip]",
        ))
        result = engine.redact("Authorization: Bearer abc123xyz...")
    """

    def __init__(
        self,
        *,
        use_builtin_patterns: bool = True,
    ) -> None:
        self._patterns: list[RedactionPattern] = []
        if use_builtin_patterns:
            self._patterns.extend(_BUILT_IN_PATTERNS)

    @property
    def patterns(self) -> list[RedactionPattern]:
        """Return a copy of the current pattern list."""
        return list(self._patterns)

    def add_pattern(self, pattern: RedactionPattern) -> None:
        """Add a custom redaction pattern."""
        self._patterns.append(pattern)

    def add_patterns(self, patterns: list[RedactionPattern]) -> None:
        """Add multiple custom redaction patterns."""
        self._patterns.extend(patterns)

    def redact(self, text: str) -> RedactionResult:
        """Apply all patterns and return redacted text with a report.

        Patterns are applied in order. Later patterns operate on
        already-redacted text, so REDACTED markers from earlier
        patterns are preserved.
        """
        all_matches: list[RedactionMatch] = []
        pattern_counts: dict[str, int] = {}
        current = text

        for pattern in self._patterns:
            new_matches: list[RedactionMatch] = []
            offset = 0

            for m in pattern.regex.finditer(current):
                new_matches.append(
                    RedactionMatch(
                        pattern_name=pattern.name,
                        start=m.start() + offset,
                        end=m.end() + offset,
                        original_length=m.end() - m.start(),
                        replacement=pattern.replacement,
                    )
                )

            if new_matches:
                count = len(new_matches)
                pattern_counts[pattern.name] = (
                    pattern_counts.get(pattern.name, 0) + count
                )
                current = pattern.regex.sub(
                    pattern.replacement, current
                )
                all_matches.extend(new_matches)

        return RedactionResult(
            redacted_text=current,
            matches=all_matches,
            pattern_counts=pattern_counts,
            total_redacted=len(all_matches),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize engine config for persistence."""
        return {
            "pattern_names": [p.name for p in self._patterns],
            "pattern_count": len(self._patterns),
        }
