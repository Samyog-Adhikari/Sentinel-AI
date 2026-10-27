"""Comprehensive test suite for Phase 3: Scope Engine and Policy Ingestion."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest

from sentinel_ai.app import create_app
from sentinel_ai.fixtures.meta_profile import get_meta_program_profile
from sentinel_ai.models import Asset, AssetKind, ScopeDecision, ScopeStatus
from sentinel_ai.scope.evaluator import ActionProposal, evaluate_scope
from sentinel_ai.scope.ip_guard import check_ip_address
from sentinel_ai.scope.normalizer import NormalizationError, normalize_target

# ---------------------------------------------------------------------------
# 1. URL & Target Normalization Tests
# ---------------------------------------------------------------------------

def test_normalization_canonical_forms() -> None:
    # Strips default port 443 on https, lowercases hostname
    scheme, host, port, path = normalize_target("HTTPS://API.Facebook.COM:443/graphql")
    assert scheme == "https"
    assert host == "api.facebook.com"
    assert port is None
    assert path == "/graphql"

    # Strips default port 80 on http
    scheme, host, port, path = normalize_target("http://Graph.Instagram.com:80/v1/media")
    assert scheme == "http"
    assert host == "graph.instagram.com"
    assert port is None
    assert path == "/v1/media"

    # Preserves non-default port
    scheme, host, port, path = normalize_target("https://api.facebook.com:8443/test")
    assert port == 8443

    # Normalizes punycode / IDNA
    _, host, _, _ = normalize_target("https://münchen.de")
    assert host == "xn--mnchen-3ya.de"


def test_normalization_rejections() -> None:
    # Rejects userinfo
    with pytest.raises(NormalizationError, match="Userinfo"):
        normalize_target("https://admin:password@api.facebook.com")

    # Rejects non-http schemes
    with pytest.raises(NormalizationError, match="Prohibited URL scheme"):
        normalize_target("gopher://api.facebook.com")

    with pytest.raises(NormalizationError, match="Prohibited URL scheme"):
        normalize_target("file:///etc/passwd")

    # Rejects obfuscated IP forms
    with pytest.raises(NormalizationError, match="hexadecimal"):
        normalize_target("http://0x7f000001/admin")

    with pytest.raises(NormalizationError, match="octal"):
        normalize_target("http://0177.0.0.1/admin")

    with pytest.raises(NormalizationError, match="integer/DWORD"):
        normalize_target("http://2130706433/admin")

    with pytest.raises(NormalizationError, match="IPv4-mapped"):
        normalize_target("http://[::ffff:127.0.0.1]/admin")


# ---------------------------------------------------------------------------
# 2. IP Address & Cloud Metadata Guard Tests
# ---------------------------------------------------------------------------

def test_ip_guard_private_and_metadata_rejections() -> None:
    # Cloud metadata endpoint
    check = check_ip_address("169.254.169.254")
    assert not check.is_safe
    assert "metadata" in check.reason.lower()

    # Loopback addresses
    for loopback in ["127.0.0.1", "127.0.0.53", "::1"]:
        check = check_ip_address(loopback)
        assert not check.is_safe
        assert "loopback" in check.reason.lower()

    # RFC 1918 Private addresses
    for private in ["10.0.0.1", "10.254.254.254", "172.16.0.1", "172.31.255.255", "192.168.1.1"]:
        check = check_ip_address(private)
        assert not check.is_safe
        assert "private" in check.reason.lower()

    # Link-local addresses
    for link_local in ["169.254.1.1", "fe80::1"]:
        check = check_ip_address(link_local)
        assert not check.is_safe
        assert "link-local" in check.reason.lower()

    # Carrier-grade NAT
    check = check_ip_address("100.64.0.1")
    assert not check.is_safe
    assert "carrier-grade" in check.reason.lower()

    # Public routable IPs are allowed
    for public_ip in ["8.8.8.8", "1.1.1.1", "157.240.241.35"]:
        check = check_ip_address(public_ip)
        assert check.is_safe


# ---------------------------------------------------------------------------
# 3. Deterministic Scope Evaluator Tests
# ---------------------------------------------------------------------------

def test_scope_exclusions_beat_inclusions() -> None:
    profile = get_meta_program_profile()

    # *.internalfb.com is out-of-scope even though it is a Meta property
    proposal = ActionProposal(
        target="https://dev.internalfb.com/api",
        method="GET",
    )
    result = evaluate_scope(proposal, profile, verify_dns=False)
    assert result.decision == ScopeDecision.DENY
    assert "out-of-scope" in result.reasons[0].lower()

    # *.corp.meta.com is out-of-scope even though *.meta.com is in-scope
    proposal = ActionProposal(
        target="https://sso.corp.meta.com/login",
        method="GET",
    )
    result = evaluate_scope(proposal, profile, verify_dns=False)
    assert result.decision == ScopeDecision.DENY
    assert "out-of-scope" in result.reasons[0].lower()


def test_scope_in_scope_and_unscoped_targets() -> None:
    profile = get_meta_program_profile()

    # In-scope wildcard match
    proposal = ActionProposal(
        target="https://graph.facebook.com/v19.0/me",
        method="GET",
        tool="passive_dns",
        action_type="recon",
    )
    result = evaluate_scope(proposal, profile, verify_dns=False)
    assert result.decision == ScopeDecision.ALLOW

    # Unscoped target completely outside program boundaries
    proposal = ActionProposal(
        target="https://attacker.com/exploit",
        method="GET",
    )
    result = evaluate_scope(proposal, profile, verify_dns=False)
    assert result.decision == ScopeDecision.DENY
    assert "does not match any in-scope" in result.reasons[0].lower()


def test_explicit_project_assets_included() -> None:
    profile = get_meta_program_profile()
    custom_asset = Asset(
        kind=AssetKind.DOMAIN,
        target="staging-partner.custom-meta-partner.com",
        scope_status=ScopeStatus.IN_SCOPE,
    )

    proposal = ActionProposal(
        target="https://staging-partner.custom-meta-partner.com/api",
        method="GET",
        tool="passive_dns",
        action_type="recon",
    )
    # Without explicit asset -> Denied
    res1 = evaluate_scope(proposal, profile, explicit_assets=[], verify_dns=False)
    assert res1.decision == ScopeDecision.DENY

    # With explicit asset -> Allowed
    res2 = evaluate_scope(proposal, profile, explicit_assets=[custom_asset], verify_dns=False)
    assert res2.decision == ScopeDecision.ALLOW


def test_consequential_action_requires_approval() -> None:
    profile = get_meta_program_profile()

    # Active tool execution transmitting traffic -> NEEDS_APPROVAL
    proposal = ActionProposal(
        action_type="http_request",
        tool="curl",
        target="https://api.instagram.com/graphql",
        method="POST",
        payload={"query": "mutation { test }"},
    )
    result = evaluate_scope(proposal, profile, verify_dns=False)
    assert result.decision == ScopeDecision.NEEDS_APPROVAL
    assert len(result.payload_hash) == 64
    assert any("consequential" in r.lower() for r in result.reasons)


def test_prohibited_methods_denied() -> None:
    profile = get_meta_program_profile()

    # DDOS / DOS methods prohibited
    for bad_method in ["ddos", "dos", "social_engineering"]:
        proposal = ActionProposal(
            action_type=bad_method,
            target="https://www.facebook.com",
            method=bad_method,
        )
        result = evaluate_scope(proposal, profile, verify_dns=False)
        assert result.decision == ScopeDecision.DENY
        assert "prohibited" in result.reasons[0].lower()


def test_rate_limit_exceeded() -> None:
    profile = get_meta_program_profile()  # max_rps is 5.0

    proposal = ActionProposal(
        target="https://www.instagram.com",
        rate=25.0,  # 25 req/s exceeds 5.0
    )
    result = evaluate_scope(proposal, profile, verify_dns=False)
    assert result.decision == ScopeDecision.DENY
    assert "exceeds program maximum" in result.reasons[0].lower()


def test_unconsented_account_denied() -> None:
    profile = get_meta_program_profile()

    proposal = ActionProposal(
        target="https://www.facebook.com",
        account_used="victim_real_user_account",
        is_own_account=False,
    )
    result = evaluate_scope(proposal, profile, verify_dns=False)
    assert result.decision == ScopeDecision.DENY
    assert "unconsented" in result.reasons[0].lower()


def test_stale_policy_blocks_actions() -> None:
    profile = get_meta_program_profile()
    # Age the profile past 24 hours
    profile.verified_at = datetime.now(UTC) - timedelta(hours=30)
    profile.updated_at = datetime.now(UTC) - timedelta(hours=30)

    proposal = ActionProposal(
        target="https://www.facebook.com",
        method="GET",
    )
    result = evaluate_scope(proposal, profile, freshness_limit_hours=24, verify_dns=False)
    assert result.decision == ScopeDecision.DENY
    assert "policy stale" in result.reasons[0].lower()


# ---------------------------------------------------------------------------
# 4. API Endpoints for Program Profiles & Scope Evaluation
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_api_programs_crud_and_evaluate() -> None:
    session_token = "token-p3"
    csrf_token = "csrf-p3"
    app = create_app(session_token=session_token, csrf_token=csrf_token)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1",
    ) as client:
        headers = {
            "Authorization": f"Bearer {session_token}",
            "X-CSRF-Token": csrf_token,
        }

        # 1. GET /v1/programs returns default seeded Meta profile
        res = await client.get("/v1/programs", headers=headers)
        assert res.status_code == 200
        programs = res.json()
        assert len(programs) >= 1
        assert programs[0]["id"] == "prog-meta-whitehat"

        # 2. GET /v1/programs/{id}
        res = await client.get("/v1/programs/prog-meta-whitehat", headers=headers)
        assert res.status_code == 200
        assert res.json()["name"] == "Meta Bug Bounty"

        # 3. POST /v1/scope/evaluate -> In-scope action evaluates deterministically
        eval_payload = {
            "action_type": "http_request",
            "tool": "curl",
            "target": "https://api.instagram.com/users",
            "method": "GET",
            "rate": 2.0,
            "account_used": "researcher_test_acc",
            "is_own_account": True,
            "justification": "Inspect endpoint header security controls",
        }
        res = await client.post(
            "/v1/scope/evaluate",
            headers=headers,
            json=eval_payload,
        )
        assert res.status_code == 200
        data = res.json()
        assert data["decision"] in ("needs_approval", "allow")
        assert len(data["payload_hash"]) == 64
        assert "api.instagram.com" in data["normalized_target"]
