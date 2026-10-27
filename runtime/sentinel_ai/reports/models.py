"""Data models for Sentinel AI report engine, templates, and checker."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from sentinel_ai.models import SeverityLevel, new_id, utc_now


class DefectSeverity(StrEnum):
    """Severity of a defect flagged by the deterministic report checker."""

    BLOCKING = "blocking"  # Blocks export without explicit override
    WARNING = "warning"    # Advisory defect
    INFO = "info"          # Style or guidance recommendation


class CheckerDefect(BaseModel):
    """A specific defect identified during report verification."""

    rule_id: str
    severity: DefectSeverity = DefectSeverity.BLOCKING
    field_name: str
    message: str
    suggestion: str = ""


class CheckerResult(BaseModel):
    """Aggregated output of the deterministic report checker."""

    passed: bool
    defect_count: int = 0
    blocking_count: int = 0
    warning_count: int = 0
    defects: list[CheckerDefect] = Field(default_factory=list)

    @property
    def has_blocking(self) -> bool:
        return self.blocking_count > 0


class ReportTemplate(BaseModel):
    """Defines requirements and fields for a program-specific report format."""

    id: str
    name: str
    program_id: str = ""
    description: str = ""
    required_sections: list[str] = Field(default_factory=list)
    program_specific_fields: list[str] = Field(default_factory=list)


class ReportSections(BaseModel):
    """Universal 19-section vulnerability report schema."""

    title: str = ""
    program_name: str = ""
    asset: str = ""
    category: str = ""  # e.g., CWE-639 / BOLA
    summary: str = ""
    endpoint: str = ""
    preconditions: str = ""
    numbered_reproduction_steps: list[str] = Field(default_factory=list)
    expected_behavior: str = ""
    actual_behavior: str = ""
    proof_of_concept: str = ""
    demonstrated_impact: str = ""
    severity: SeverityLevel | str = SeverityLevel.MEDIUM
    severity_rationale: str = ""
    cvss_vector: str = ""
    cvss_score: float | None = None
    root_cause: str = ""
    remediation: str = ""
    environment_limitations: str = ""
    redacted_artifacts: list[str] = Field(default_factory=list)
    duplicate_checks: str = ""
    program_fields: dict[str, Any] = Field(default_factory=dict)
    ai_disclosure: str = (
        "Report generated with assistance from Sentinel AI; "
        "independently verified and reviewed by human security researcher."
    )


class Report(BaseModel):
    """A generated or researcher-edited security report."""

    id: str = Field(default_factory=new_id)
    finding_id: str
    project_id: str = ""
    program_id: str = ""
    template_id: str = "meta_bug_bounty"
    sections: ReportSections = Field(default_factory=ReportSections)
    version: int = 1
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    checker_result: CheckerResult | None = None
    override_reason: str = ""  # For exporting despite blocking defects


class ReportVersion(BaseModel):
    """Immutable snapshot of a report version."""

    version_number: int
    report_id: str
    content_markdown: str
    content_json: str
    checker_passed: bool
    created_at: datetime = Field(default_factory=utc_now)
    override_reason: str = ""
