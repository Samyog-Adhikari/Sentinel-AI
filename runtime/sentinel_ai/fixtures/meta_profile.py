"""Default ProgramProfile fixture for the Meta Bug Bounty program."""

from __future__ import annotations

from datetime import UTC, datetime

from sentinel_ai.models import (
    AccountRequirements,
    AutomationRules,
    PolicySource,
    ProgramProfile,
)


def get_meta_program_profile() -> ProgramProfile:
    """Return the canonical Meta Bug Bounty program profile fixture."""
    now = datetime.now(UTC)
    return ProgramProfile(
        id="prog-meta-whitehat",
        name="Meta Bug Bounty",
        platform="Direct",
        official_url="https://www.facebook.com/whitehat/",
        assets_in_scope=[
            "*.facebook.com",
            "*.instagram.com",
            "*.whatsapp.com",
            "*.oculus.com",
            "*.meta.com",
            "*.threads.net",
            "*.messenger.com",
        ],
        assets_out_of_scope=[
            "*.corp.meta.com",
            "*.internalfb.com",
            "internet.org",
            "*.zendesk.com",
        ],
        methods_allowed=[
            "GET",
            "POST",
            "PUT",
            "DELETE",
            "PATCH",
            "HEAD",
            "OPTIONS",
            "http_request",
            "recon",
            "fuzz",
        ],
        methods_prohibited=[
            "ddos",
            "dos",
            "social_engineering",
            "phishing",
            "physical_security",
            "spam",
        ],
        automation=AutomationRules(
            allowed=True,
            max_rps=5.0,
            notes="Do not exceed 5 requests per second. Use dedicated test accounts only.",
        ),
        accounts=AccountRequirements(
            requirements=(
                "Test accounts created specifically for research. "
                "Never interact with real user accounts."
            ),
        ),
        vuln_classes=[
            "Remote Code Execution (RCE)",
            "SQL Injection (SQLi)",
            "Server-Side Request Forgery (SSRF)",
            "Broken Object Level Authorization (BOLA/IDOR)",
            "Account Takeover (ATO)",
            "OAuth and Authentication Flaws",
            "Cross-Site Scripting (XSS)",
            "Cross-Site Request Forgery (CSRF)",
        ],
        severity_rules=(
            "Bounty amounts determined by demonstrated impact, exploitability, and scope."
        ),
        reward_criteria="Demonstrated impact on Meta production infrastructure or user privacy.",
        required_report_fields=[
            "Title",
            "Vulnerability Type",
            "Asset / Endpoint",
            "Step-by-step Reproduction",
            "Impact Demonstration",
            "Remediation",
        ],
        disclosure_rules=(
            "Coordinated disclosure. Do not disclose findings publicly without Meta authorization."
        ),
        sources=[
            PolicySource(
                url="https://www.facebook.com/whitehat/info/",
                quote_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                retrieved_at=now,
            )
        ],
        version="2026.1",
        verified_at=now,
        verified_by="Sentinel AI Core Policy Ingestion",
        created_at=now,
        updated_at=now,
    )
