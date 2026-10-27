"""Deterministic report verification engine with rules from TRD § 11."""

from __future__ import annotations

import re

from sentinel_ai.evidence.redaction import RedactionEngine
from sentinel_ai.reports.models import (
    CheckerDefect,
    CheckerResult,
    DefectSeverity,
    Report,
)
from sentinel_ai.reports.templates import get_template


class ReportChecker:
    """Deterministic rule-based report checker."""

    def __init__(self) -> None:
        self.redaction_engine = RedactionEngine()

    def check(self, report: Report) -> CheckerResult:
        """Run all deterministic validation rules against *report*."""
        defects: list[CheckerDefect] = []
        sections = report.sections
        template = get_template(report.template_id)

        # ── Rule 1: Required Sections ─────────────────────────────────
        required_map = {
            "title": sections.title,
            "summary": sections.summary,
            "asset": sections.asset,
            "expected_behavior": sections.expected_behavior,
            "actual_behavior": sections.actual_behavior,
            "demonstrated_impact": sections.demonstrated_impact,
            "remediation": sections.remediation,
        }

        for field_name, value in required_map.items():
            if not value or not str(value).strip():
                defects.append(
                    CheckerDefect(
                        rule_id="RULE_REQ_SECTIONS",
                        severity=DefectSeverity.BLOCKING,
                        field_name=field_name,
                        message=f"Required report field '{field_name}' is empty.",
                        suggestion=f"Provide a thorough description for {field_name}.",
                    )
                )

        # ── Rule 2: Numbered Reproduction Steps ───────────────────────
        steps = sections.numbered_reproduction_steps
        if not steps or len(steps) == 0:
            defects.append(
                CheckerDefect(
                    rule_id="RULE_NUMBERED_STEPS",
                    severity=DefectSeverity.BLOCKING,
                    field_name="numbered_reproduction_steps",
                    message="Reproduction procedure is missing or has no steps.",
                    suggestion=(
                        "Add sequentially numbered reproduction steps "
                        "(e.g. 1. Log in... 2. Send request...)."
                    ),
                )
            )
        elif len(steps) < 2:
            defects.append(
                CheckerDefect(
                    rule_id="RULE_NUMBERED_STEPS",
                    severity=DefectSeverity.WARNING,
                    field_name="numbered_reproduction_steps",
                    message="Reproduction procedure has fewer than 2 distinct steps.",
                    suggestion="Break reproduction procedure into discrete sequential actions.",
                )
            )

        # ── Rule 3: Impact Supported by Evidence ───────────────────────
        if sections.demonstrated_impact and not sections.redacted_artifacts:
            defects.append(
                CheckerDefect(
                    rule_id="RULE_IMPACT_SUPPORT",
                    severity=DefectSeverity.BLOCKING,
                    field_name="redacted_artifacts",
                    message=(
                        "Demonstrated impact claims are not supported by "
                        "any cited evidence artifacts."
                    ),
                    suggestion=(
                        "Link at least one verified evidence artifact "
                        "demonstrating the claimed impact."
                    ),
                )
            )

        # ── Rule 4: Secret Redaction (No Unredacted Secrets) ──────────
        # Concatenate textual fields to scan for cleartext secrets
        content_to_scan = "\n".join([
            sections.title,
            sections.summary,
            sections.endpoint,
            sections.preconditions,
            "\n".join(sections.numbered_reproduction_steps),
            sections.expected_behavior,
            sections.actual_behavior,
            sections.proof_of_concept,
            sections.demonstrated_impact,
            sections.root_cause,
            sections.remediation,
            str(sections.program_fields),
        ])

        redact_res = self.redaction_engine.redact(content_to_scan)
        if redact_res.total_redacted > 0:
            found_secrets = ", ".join(redact_res.pattern_counts.keys())
            defects.append(
                CheckerDefect(
                    rule_id="RULE_NO_UNREDACTED_SECRETS",
                    severity=DefectSeverity.BLOCKING,
                    field_name="unredacted_secrets",
                    message=(
                        f"Report contains unredacted credentials/PII ({found_secrets}). "
                        "All live tokens, passwords, and sensitive identifiers must be scrubbed."
                    ),
                    suggestion="Replace sensitive strings with [REDACTED:...] markers.",
                )
            )

        # ── Rule 5: Scope & Target Validation ─────────────────────────
        out_of_scope_patterns = [
            r"\b169\.254\.\d+\.\d+\b",  # AWS/GCP cloud metadata
            r"\blocalhost\b",
            r"\b127\.0\.0\.\d+\b",
            r"\b0\.0\.0\.0\b",
        ]
        for pat in out_of_scope_patterns:
            if re.search(pat, sections.asset or ""):
                defects.append(
                    CheckerDefect(
                        rule_id="RULE_SCOPE_VALIDATION",
                        severity=DefectSeverity.BLOCKING,
                        field_name="asset",
                        message=(
                            f"Target asset '{sections.asset}' contains "
                            "prohibited/private address space."
                        ),
                        suggestion="Ensure report targets valid authorized program assets only.",
                    )
                )
                break

        # ── Rule 6: Anti-Inflation (Severity vs Impact) ───────────────
        sev = str(sections.severity).lower()
        impact = sections.demonstrated_impact.lower()

        if "critical" in sev:
            high_impact_signals = [
                "remote code execution",
                "rce",
                "account takeover",
                "database",
                "sql injection",
                "sqli",
                "admin",
                "privilege escalation",
                "unauthenticated",
            ]
            if not any(signal in impact for signal in high_impact_signals):
                defects.append(
                    CheckerDefect(
                        rule_id="RULE_ANTI_INFLATION",
                        severity=DefectSeverity.BLOCKING,
                        field_name="severity",
                        message=(
                            "Critical severity claimed without demonstrated high-impact evidence "
                            "(e.g., RCE, account takeover, full tenant database disclosure)."
                        ),
                        suggestion=(
                            "Align severity to Medium or High, or document critical impact proof."
                        ),
                    )
                )

        # ── Rule 7: Unsupported Exploitation Claim ─────────────────────
        if ("exploited" in impact or "full compromise" in impact) and not sections.proof_of_concept:
            defects.append(
                CheckerDefect(
                    rule_id="RULE_NO_UNSUPPORTED_EXPLOIT",
                    severity=DefectSeverity.BLOCKING,
                    field_name="proof_of_concept",
                    message="Report claims exploitation without a verified proof of concept.",
                    suggestion=(
                        "Attach reproducible PoC or tone down "
                        "exploitation claims to observed behavior."
                    ),
                )
            )

        # ── Rule 8: Mandatory AI Disclosure ───────────────────────────
        if not sections.ai_disclosure or "Sentinel AI" not in sections.ai_disclosure:
            defects.append(
                CheckerDefect(
                    rule_id="RULE_AI_DISCLOSURE",
                    severity=DefectSeverity.BLOCKING,
                    field_name="ai_disclosure",
                    message="Mandatory AI transparency disclosure line is missing.",
                    suggestion=(
                        "Include: 'Report generated with assistance from Sentinel AI; "
                        "independently verified and reviewed by human security researcher.'"
                    ),
                )
            )

        # ── Rule 9: Program-Specific Fields ───────────────────────────
        if template.program_specific_fields:
            for p_field in template.program_specific_fields:
                field_val = sections.program_fields.get(p_field)
                if not field_val or not str(field_val).strip():
                    defects.append(
                        CheckerDefect(
                            rule_id="RULE_PROGRAM_FIELDS",
                            severity=DefectSeverity.BLOCKING,
                            field_name=f"program_fields.{p_field}",
                            message=(
                                f"Mandatory field '{p_field}' for '{template.name}' is missing."
                            ),
                            suggestion=f"Provide '{p_field}' as required by {template.name}.",
                        )
                    )

        # Summarize results
        blocking = [d for d in defects if d.severity == DefectSeverity.BLOCKING]
        warnings = [d for d in defects if d.severity == DefectSeverity.WARNING]

        result = CheckerResult(
            passed=len(blocking) == 0,
            defect_count=len(defects),
            blocking_count=len(blocking),
            warning_count=len(warnings),
            defects=defects,
        )

        report.checker_result = result
        return result
