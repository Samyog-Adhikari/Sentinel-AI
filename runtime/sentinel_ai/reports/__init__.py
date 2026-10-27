"""Sentinel AI Reporting Engine.

Components:
- Models: Report, ReportSections, ReportTemplate, CheckerDefect, CheckerResult
- Templates: Universal, Meta Bug Bounty
- Generator: Structured report assembly from findings & evidence
- Checker: Deterministic TRD §11 validation rules
- Exporters: Markdown, JSON, and PDF
"""

from __future__ import annotations

from sentinel_ai.reports.checker import ReportChecker
from sentinel_ai.reports.exporters import (
    ReportExportBlockedError,
    export_json,
    export_markdown,
    export_pdf,
    export_report,
)
from sentinel_ai.reports.generator import generate_report
from sentinel_ai.reports.models import (
    CheckerDefect,
    CheckerResult,
    DefectSeverity,
    Report,
    ReportSections,
    ReportTemplate,
    ReportVersion,
)
from sentinel_ai.reports.templates import (
    META_BUG_BOUNTY_TEMPLATE,
    UNIVERSAL_TEMPLATE,
    get_template,
    list_templates,
)

__all__ = [
    "META_BUG_BOUNTY_TEMPLATE",
    "UNIVERSAL_TEMPLATE",
    "CheckerDefect",
    "CheckerResult",
    "DefectSeverity",
    "Report",
    "ReportChecker",
    "ReportExportBlockedError",
    "ReportSections",
    "ReportTemplate",
    "ReportVersion",
    "export_json",
    "export_markdown",
    "export_pdf",
    "export_report",
    "generate_report",
    "get_template",
    "list_templates",
]
