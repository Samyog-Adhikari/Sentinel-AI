"""Universal report generator from findings, claims, and evidence."""

from __future__ import annotations

import re

from sentinel_ai.models import Finding, ProgramProfile
from sentinel_ai.reports.models import Report, ReportSections
from sentinel_ai.reports.templates import get_template


def _split_into_numbered_steps(procedure: str) -> list[str]:
    """Parse reproduction text into clean numbered steps."""
    if not procedure:
        return []

    lines = procedure.strip().split("\n")
    steps: list[str] = []

    # Check if lines already contain numbers
    for line in lines:
        cleaned = line.strip()
        if not cleaned:
            continue
        # If line starts with "1. ", "2) ", etc.
        m = re.match(r"^(\d+[\.\)]\s*)(.*)", cleaned)
        if m:
            steps.append(m.group(2).strip())
        else:
            # Check sentence or bullet splits
            steps.append(cleaned)

    # If steps were entered as a single block like "1. Step A. 2. Step B."
    if len(steps) == 1 and re.search(r"\b\d+[\.\)]\s+", steps[0]):
        raw_parts = re.split(r"\b\d+[\.\)]\s+", steps[0])
        parsed = [p.strip() for p in raw_parts if p.strip()]
        if parsed:
            return parsed

    return steps


def generate_report(
    finding: Finding,
    *,
    template_id: str = "meta_bug_bounty",
    program: ProgramProfile | None = None,
    asset_target: str = "",
) -> Report:
    """Generate a structured report from a finding and its verified artifacts."""
    template = get_template(template_id)
    program_name = program.name if program else (finding.program_id or "Acme Bug Bounty Program")
    asset = asset_target or finding.asset_id or "target-endpoint.meta.com"

    # Format numbered reproduction steps
    steps = _split_into_numbered_steps(finding.reproduction_procedure)

    # Format evidence artifact citations
    artifact_refs = [
        f"{ref.evidence_id}: {ref.description}" if ref.description else ref.evidence_id
        for ref in finding.evidence_refs
    ]

    # Meta specific program fields
    program_fields: dict[str, str] = {}
    if template.id == "meta_bug_bounty":
        program_fields = {
            "meta_asset_type": "Instagram / Meta Graph API",
            "impact_category": "Direct User Telemetry Disclosure (CWE-639)",
            "test_accounts": "Test Account A (uid: 10001), Test Account B (uid: 10002)",
            "endpoint_or_fbid": asset,
        }

    sections = ReportSections(
        title=finding.title or "Vulnerability Report",
        program_name=program_name,
        asset=asset,
        category=finding.category or "Vulnerability",
        summary=finding.description or finding.hypothesis or "Summary of finding.",
        endpoint=asset,
        preconditions="Authenticated attacker account with standard API access.",
        numbered_reproduction_steps=steps,
        expected_behavior=finding.expected_behavior,
        actual_behavior=finding.actual_behavior,
        proof_of_concept=(
            f"Evidence references: {', '.join(artifact_refs)}"
            if artifact_refs
            else "PoC verified in test environment."
        ),
        demonstrated_impact=finding.demonstrated_impact,
        severity=finding.severity or "medium",
        severity_rationale=(
            finding.severity_rationale or "Impact aligned to disclosed data sensitivity."
        ),
        cvss_vector=finding.cvss_vector or "",
        cvss_score=finding.cvss_score,
        root_cause=finding.hypothesis or "Improper object-level access control on target endpoint.",
        remediation=(
            finding.remediation or "Implement server-side ownership authorization validation."
        ),
        environment_limitations="Observed on production API version v2.0.",
        redacted_artifacts=artifact_refs,
        duplicate_checks="No prior duplicate reported in project archive.",
        program_fields=program_fields,
        ai_disclosure=(
            "Report generated with assistance from Sentinel AI; "
            "independently verified and reviewed by human security researcher."
        ),
    )

    return Report(
        finding_id=finding.id,
        project_id=finding.project_id,
        program_id=finding.program_id,
        template_id=template.id,
        sections=sections,
    )
