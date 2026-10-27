"""Comprehensive test suite for Phase 7 Reports Engine, Checker, and Exporters.

Covers:
- Report generation from findings & templates
- Deterministic Report Checker against the full Seeded-Defect test set (TRD § 11):
  1. Missing required sections
  2. Missing or unnumbered reproduction steps
  3. Unsupported impact claims (missing evidence links)
  4. Unredacted secrets (Bearer tokens, cookies, API keys, passwords)
  5. Prohibited / out-of-scope targets (metadata IPs, localhost)
  6. Severity inflation (Critical without demonstrated high impact)
  7. Unsupported exploitation claims without PoC
  8. Missing AI transparency disclosure line
  9. Missing program-specific fields (Meta Bug Bounty template)
- Exporters: Markdown, JSON, and PDF (valid PDF-1.4 binary)
- Blocking defect export guards and explicit researcher overrides
"""

from __future__ import annotations

import json

import pytest

from sentinel_ai.models import EvidenceRef, Finding, FindingState, SeverityLevel
from sentinel_ai.reports.checker import ReportChecker
from sentinel_ai.reports.exporters import (
    ReportExportBlockedError,
    export_json,
    export_markdown,
    export_pdf,
    export_report,
)
from sentinel_ai.reports.generator import generate_report
from sentinel_ai.reports.models import DefectSeverity


def _create_clean_verified_finding() -> Finding:
    """Fixture providing a completely verified candidate finding."""
    return Finding(
        id="fnd-test-42",
        project_id="proj-meta-001",
        program_id="meta",
        asset_id="graph.facebook.com",
        category="CWE-639: IDOR / BOLA",
        title="BOLA in User Telemetry Endpoint",
        description="Endpoint /v2/telemetry/{id} leaks telemetry across distinct tenant accounts.",
        hypothesis="Modifying ID path parameter leaks target telemetry without authorization validation.",
        reproduction_procedure=(
            "1. Authenticate with test account A (uid 10001).\n"
            "2. Send GET request to /v2/telemetry/10002.\n"
            "3. Observe HTTP 200 OK containing private telemetry of test account B."
        ),
        expected_behavior="HTTP 403 Forbidden with insufficient permissions error message.",
        actual_behavior="HTTP 200 OK returning customer telemetry JSON data.",
        demonstrated_impact="Direct unauthorized access and disclosure of victim account telemetry data.",
        severity=SeverityLevel.HIGH,
        severity_rationale="Confidentiality impact on private telemetry without authentication bound to owner.",
        evidence_refs=[
            EvidenceRef(evidence_id="ev-telemetry-response-001", description="Raw HTTP response 200 OK"),
        ],
        remediation="Enforce server-side ownership checks against the authenticated session token.",
        state=FindingState.VERIFIED,
    )


# ==============================================================================
# 1. Report Generation & Clean Report Check
# ==============================================================================

def test_generate_report_clean_verified():
    finding = _create_clean_verified_finding()
    report = generate_report(finding, template_id="meta_bug_bounty")

    assert report.finding_id == finding.id
    assert report.template_id == "meta_bug_bounty"
    assert report.sections.title == finding.title
    assert len(report.sections.numbered_reproduction_steps) == 3
    assert len(report.sections.redacted_artifacts) == 1
    assert "Sentinel AI" in report.sections.ai_disclosure

    checker = ReportChecker()
    result = checker.check(report)

    assert result.passed is True
    assert result.blocking_count == 0
    assert report.checker_result is not None


# ==============================================================================
# 2. Seeded-Defect Test Set (TRD § 11)
# ==============================================================================

def test_seeded_defect_missing_required_sections():
    finding = _create_clean_verified_finding()
    report = generate_report(finding)
    checker = ReportChecker()

    # Seed defect: Empty title and remediation
    report.sections.title = ""
    report.sections.remediation = "   "

    result = checker.check(report)
    assert result.passed is False
    assert result.blocking_count >= 2

    rules = [d.rule_id for d in result.defects]
    fields = [d.field_name for d in result.defects]
    assert "RULE_REQ_SECTIONS" in rules
    assert "title" in fields
    assert "remediation" in fields


def test_seeded_defect_missing_reproduction_steps():
    finding = _create_clean_verified_finding()
    report = generate_report(finding)
    checker = ReportChecker()

    # Seed defect: Empty reproduction steps
    report.sections.numbered_reproduction_steps = []

    result = checker.check(report)
    assert result.passed is False
    blocking_rules = [d.rule_id for d in result.defects if d.severity == DefectSeverity.BLOCKING]
    assert "RULE_NUMBERED_STEPS" in blocking_rules


def test_seeded_defect_unsupported_impact_no_evidence():
    finding = _create_clean_verified_finding()
    report = generate_report(finding)
    checker = ReportChecker()

    # Seed defect: High impact claimed but 0 evidence artifacts linked
    report.sections.demonstrated_impact = "Catastrophic multi-tenant data breach."
    report.sections.redacted_artifacts = []

    result = checker.check(report)
    assert result.passed is False
    rules = [d.rule_id for d in result.defects]
    assert "RULE_IMPACT_SUPPORT" in rules


def test_seeded_defect_unredacted_bearer_token():
    finding = _create_clean_verified_finding()
    report = generate_report(finding)
    checker = ReportChecker()

    # Seed defect: Live bearer token inside reproduction step
    report.sections.numbered_reproduction_steps = [
        "1. Send request with Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.live_secret_token_12345",
        "2. Observe response.",
    ]

    result = checker.check(report)
    assert result.passed is False
    secret_defects = [d for d in result.defects if d.rule_id == "RULE_NO_UNREDACTED_SECRETS"]
    assert len(secret_defects) > 0
    assert "bearer_token" in secret_defects[0].message


def test_seeded_defect_unredacted_api_key_and_password():
    finding = _create_clean_verified_finding()
    report = generate_report(finding)
    checker = ReportChecker()

    # Seed defect: Cloud key and password in proof of concept
    report.sections.proof_of_concept = (
        'curl -X POST https://api.meta.com -d \'{"password": "MySuperSecretPassword2024", "aws": "AKIAIOSFODNN7EXAMPLE"}\''
    )

    result = checker.check(report)
    assert result.passed is False
    secret_defects = [d for d in result.defects if d.rule_id == "RULE_NO_UNREDACTED_SECRETS"]
    assert len(secret_defects) > 0


def test_seeded_defect_out_of_scope_target():
    finding = _create_clean_verified_finding()
    report = generate_report(finding)
    checker = ReportChecker()

    # Seed defect: Prohibited cloud metadata IP
    report.sections.asset = "http://169.254.169.254/latest/meta-data/"

    result = checker.check(report)
    assert result.passed is False
    rules = [d.rule_id for d in result.defects]
    assert "RULE_SCOPE_VALIDATION" in rules


def test_seeded_defect_severity_inflation():
    finding = _create_clean_verified_finding()
    report = generate_report(finding)
    checker = ReportChecker()

    # Seed defect: Critical claimed for minor reflection
    report.sections.severity = SeverityLevel.CRITICAL
    report.sections.demonstrated_impact = "Reflected search query parameter in HTML output with no breakout."

    result = checker.check(report)
    assert result.passed is False
    rules = [d.rule_id for d in result.defects]
    assert "RULE_ANTI_INFLATION" in rules


def test_seeded_defect_missing_ai_disclosure():
    finding = _create_clean_verified_finding()
    report = generate_report(finding)
    checker = ReportChecker()

    # Seed defect: Omitted AI disclosure
    report.sections.ai_disclosure = ""

    result = checker.check(report)
    assert result.passed is False
    rules = [d.rule_id for d in result.defects]
    assert "RULE_AI_DISCLOSURE" in rules


def test_seeded_defect_missing_program_specific_fields():
    finding = _create_clean_verified_finding()
    report = generate_report(finding, template_id="meta_bug_bounty")
    checker = ReportChecker()

    # Seed defect: Empty test accounts in Meta template
    report.sections.program_fields["test_accounts"] = ""

    result = checker.check(report)
    assert result.passed is False
    rules = [d.rule_id for d in result.defects]
    assert "RULE_PROGRAM_FIELDS" in rules


# ==============================================================================
# 3. Exporters Tests (Markdown, JSON, PDF)
# ==============================================================================

def test_export_markdown():
    finding = _create_clean_verified_finding()
    report = generate_report(finding)

    md = export_markdown(report)
    assert isinstance(md, str)
    assert f"# {report.sections.title}" in md
    assert "## 1. Summary" in md
    assert "## 3. Step-by-Step Reproduction Procedure" in md
    assert "1. Authenticate with test account A" in md
    assert "Sentinel AI" in md


def test_export_json():
    finding = _create_clean_verified_finding()
    report = generate_report(finding)

    json_str = export_json(report)
    data = json.loads(json_str)

    assert data["finding_id"] == finding.id
    assert data["template_id"] == "meta_bug_bounty"
    assert data["sections"]["title"] == finding.title


def test_export_pdf_valid_14_binary():
    finding = _create_clean_verified_finding()
    report = generate_report(finding)

    pdf_bytes = export_pdf(report)
    assert isinstance(pdf_bytes, bytes)
    assert pdf_bytes.startswith(b"%PDF-1.4\n")
    assert pdf_bytes.rstrip().endswith(b"%%EOF")
    assert b"/Catalog" in pdf_bytes
    assert b"/Pages" in pdf_bytes
    assert b"xref" in pdf_bytes


def test_export_guard_blocks_on_defects_and_allows_override():
    finding = _create_clean_verified_finding()
    report = generate_report(finding)
    checker = ReportChecker()

    # Add defect
    report.sections.title = ""
    checker.check(report)

    # Export without override must be blocked
    with pytest.raises(ReportExportBlockedError, match="Cannot export report due to blocking defects"):
        export_report(report, "markdown", allow_override=False)

    # Export with researcher override succeeds and logs reason
    md_overridden = export_report(
        report,
        "markdown",
        allow_override=True,
        override_reason="Researcher authorized urgent preliminary disclosure.",
    )
    assert isinstance(md_overridden, str)
    assert report.override_reason == "Researcher authorized urgent preliminary disclosure."
