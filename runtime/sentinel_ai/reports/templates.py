"""Report templates for Sentinel AI."""

from __future__ import annotations

from sentinel_ai.reports.models import ReportTemplate

UNIVERSAL_TEMPLATE = ReportTemplate(
    id="universal",
    name="Universal Vulnerability Report",
    description="Comprehensive 19-section vulnerability report template.",
    required_sections=[
        "title",
        "program_name",
        "asset",
        "category",
        "summary",
        "endpoint",
        "numbered_reproduction_steps",
        "expected_behavior",
        "actual_behavior",
        "demonstrated_impact",
        "severity",
        "remediation",
        "ai_disclosure",
    ],
    program_specific_fields=[],
)

META_BUG_BOUNTY_TEMPLATE = ReportTemplate(
    id="meta_bug_bounty",
    name="Meta Bug Bounty Report Template",
    program_id="meta",
    description="Official Meta Whitehat Bug Bounty reporting format.",
    required_sections=[
        "title",
        "program_name",
        "asset",
        "category",
        "summary",
        "endpoint",
        "numbered_reproduction_steps",
        "expected_behavior",
        "actual_behavior",
        "demonstrated_impact",
        "severity",
        "remediation",
        "ai_disclosure",
    ],
    program_specific_fields=[
        "meta_asset_type",     # Facebook, Instagram, WhatsApp, Messenger, Oculus
        "impact_category",     # Account Takeover, Direct PII Leak, BOLA/IDOR, RCE
        "test_accounts",       # Dedicated test accounts utilized
        "endpoint_or_fbid",    # Graph API node, endpoint, or FBID
    ],
)

_TEMPLATES: dict[str, ReportTemplate] = {
    "universal": UNIVERSAL_TEMPLATE,
    "meta_bug_bounty": META_BUG_BOUNTY_TEMPLATE,
}


def get_template(template_id: str) -> ReportTemplate:
    """Retrieve template by identifier or default to Meta Bug Bounty."""
    return _TEMPLATES.get(template_id, META_BUG_BOUNTY_TEMPLATE)


def list_templates() -> list[ReportTemplate]:
    """List all available reporting templates."""
    return list(_TEMPLATES.values())
