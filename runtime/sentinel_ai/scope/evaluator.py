"""Deterministic scope evaluator for Sentinel AI.

Pure function implementing the 10-step scope evaluation algorithm
matching TRD Section 7 and Agent Specification Phase 3.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, Field

from sentinel_ai.models import (
    Asset,
    ProgramProfile,
    ScopeDecision,
)
from sentinel_ai.scope.ip_guard import resolve_and_verify_host
from sentinel_ai.scope.normalizer import NormalizationError, normalize_target
from sentinel_ai.scope.patterns import match_scope_pattern


class ActionProposal(BaseModel):
    """An action proposed by an agent or researcher for scope validation."""
    action_type: str = "http_request"  # http_request, tool_execution, recon, fuzz, exploit
    tool: str = "curl"
    target: str
    method: str = "GET"
    rate: float = 1.0  # requests per second
    account_used: str = "test_account"  # identifier or name of account
    is_own_account: bool = True  # True if user-owned test account
    justification: str = ""
    payload: dict[str, Any] = Field(default_factory=dict)


class ScopeEvaluationResult(BaseModel):
    """Output of the deterministic scope engine."""
    decision: ScopeDecision
    reasons: list[str]
    rule_ids: list[str] = Field(default_factory=list)
    normalized_target: str
    payload_hash: str = ""
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


def calculate_payload_hash(proposal: ActionProposal) -> str:
    """Calculate deterministic SHA-256 hash of the proposed action."""
    payload_dict = {
        "action_type": proposal.action_type,
        "tool": proposal.tool,
        "target": proposal.target,
        "method": proposal.method,
        "rate": proposal.rate,
        "account_used": proposal.account_used,
        "payload": proposal.payload,
    }
    serialized = json.dumps(payload_dict, sort_keys=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def evaluate_scope(
    proposal: ActionProposal,
    profile: ProgramProfile | None,
    explicit_assets: list[Asset] | None = None,
    freshness_limit_hours: int = 24,
    verify_dns: bool = True,
) -> ScopeEvaluationResult:
    """Pure deterministic function evaluating an action proposal against program scope rules.

    Implements TRD Section 7 algorithm.
    """
    reasons: list[str] = []
    rule_ids: list[str] = []
    assets = explicit_assets or []
    payload_hash = calculate_payload_hash(proposal)

    # -------------------------------------------------------------------------
    # 1. Program Profile Freshness Check
    # -------------------------------------------------------------------------
    rule_ids.append("RULE-01-POLICY-FRESHNESS")
    if not profile:
        return ScopeEvaluationResult(
            decision=ScopeDecision.DENY,
            reasons=["Missing program profile: no active policy configured"],
            rule_ids=rule_ids,
            normalized_target=proposal.target,
            payload_hash=payload_hash,
        )

    # Check verified timestamp
    now = datetime.now(UTC)
    last_verified = profile.verified_at or profile.updated_at
    age_limit = timedelta(hours=freshness_limit_hours)

    if (now - last_verified) > age_limit:
        return ScopeEvaluationResult(
            decision=ScopeDecision.DENY,
            reasons=[
                f"Policy stale: profile verified at {last_verified.isoformat()} "
                f"exceeds freshness limit of {freshness_limit_hours} hours",
            ],
            rule_ids=rule_ids,
            normalized_target=proposal.target,
            payload_hash=payload_hash,
        )

    # -------------------------------------------------------------------------
    # 2. Target Normalization
    # -------------------------------------------------------------------------
    rule_ids.append("RULE-02-TARGET-NORMALIZATION")
    try:
        scheme, hostname, port, path = normalize_target(proposal.target)
        port_str = f":{port}" if port else ""
        scheme_prefix = f"{scheme}://" if scheme else ""
        normalized_target = f"{scheme_prefix}{hostname}{port_str}{path}"
    except NormalizationError as e:
        return ScopeEvaluationResult(
            decision=ScopeDecision.DENY,
            reasons=[f"Target normalization rejected: {e}"],
            rule_ids=rule_ids,
            normalized_target=proposal.target,
            payload_hash=payload_hash,
        )

    # -------------------------------------------------------------------------
    # 3. Out-Of-Scope Patterns (Exclusions ALWAYS beat inclusions)
    # -------------------------------------------------------------------------
    rule_ids.append("RULE-03-OUT-OF-SCOPE-EXCLUSION")
    for out_pattern in profile.assets_out_of_scope:
        if match_scope_pattern(out_pattern, normalized_target, hostname):
            return ScopeEvaluationResult(
                decision=ScopeDecision.DENY,
                reasons=[
                    f"Target matches explicit out-of-scope pattern: '{out_pattern}'",
                ],
                rule_ids=rule_ids,
                normalized_target=normalized_target,
                payload_hash=payload_hash,
            )

    # -------------------------------------------------------------------------
    # 4. In-Scope Patterns & Explicit Assets
    # -------------------------------------------------------------------------
    rule_ids.append("RULE-04-IN-SCOPE-INCLUSION")
    in_scope_matched = False
    matched_pattern = ""

    # Check program profile rules
    for in_pattern in profile.assets_in_scope:
        if match_scope_pattern(in_pattern, normalized_target, hostname):
            in_scope_matched = True
            matched_pattern = in_pattern
            break

    # Check explicit project assets
    if not in_scope_matched:
        for asset in assets:
            if match_scope_pattern(asset.target, normalized_target, hostname):
                in_scope_matched = True
                matched_pattern = f"explicit_asset:{asset.target}"
                break

    if not in_scope_matched:
        return ScopeEvaluationResult(
            decision=ScopeDecision.DENY,
            reasons=[
                f"Target '{normalized_target}' does not match any in-scope rule or asset",
            ],
            rule_ids=rule_ids,
            normalized_target=normalized_target,
            payload_hash=payload_hash,
        )

    reasons.append(f"In-scope rule match: '{matched_pattern}'")

    # -------------------------------------------------------------------------
    # 5. DNS Resolution and Private/Metadata IP Guard
    # -------------------------------------------------------------------------
    rule_ids.append("RULE-05-DNS-IP-VERIFICATION")
    if verify_dns:
        dns_ok, dns_reason, resolved_ips = resolve_and_verify_host(hostname)
        if not dns_ok:
            return ScopeEvaluationResult(
                decision=ScopeDecision.DENY,
                reasons=[f"DNS IP verification failed: {dns_reason}"],
                rule_ids=rule_ids,
                normalized_target=normalized_target,
                payload_hash=payload_hash,
            )
        reasons.append(f"DNS resolved to public routable IP: {', '.join(resolved_ips)}")

    # -------------------------------------------------------------------------
    # 6. Method Check (Allowlist and Prohibitions)
    # -------------------------------------------------------------------------
    rule_ids.append("RULE-06-METHOD-CHECK")
    method_upper = proposal.method.upper()

    # Check prohibited methods first
    for prohibited in profile.methods_prohibited:
        if prohibited.upper() == method_upper or prohibited.lower() == proposal.action_type:
            return ScopeEvaluationResult(
                decision=ScopeDecision.DENY,
                reasons=[f"Method '{proposal.method}' is explicitly prohibited by policy"],
                rule_ids=rule_ids,
                normalized_target=normalized_target,
                payload_hash=payload_hash,
            )

    # Check allowed methods if specified
    if profile.methods_allowed:
        allowed_normalized = [m.upper() for m in profile.methods_allowed]
        if (
            method_upper not in allowed_normalized
            and proposal.action_type.upper() not in allowed_normalized
        ):
            return ScopeEvaluationResult(
                decision=ScopeDecision.DENY,
                reasons=[
                    f"Method '{proposal.method}' is not in policy allowed methods list: "
                    f"{profile.methods_allowed}",
                ],
                rule_ids=rule_ids,
                normalized_target=normalized_target,
                payload_hash=payload_hash,
            )

    # -------------------------------------------------------------------------
    # 7. Rate and Concurrency Limits
    # -------------------------------------------------------------------------
    rule_ids.append("RULE-07-RATE-LIMIT-CHECK")
    max_rps = profile.automation.max_rps
    if max_rps is not None and proposal.rate > max_rps:
        return ScopeEvaluationResult(
            decision=ScopeDecision.DENY,
            reasons=[
                (
                    f"Proposed request rate {proposal.rate} req/s "
                    f"exceeds program maximum of {max_rps} req/s"
                ),
            ],
            rule_ids=rule_ids,
            normalized_target=normalized_target,
            payload_hash=payload_hash,
        )

    # -------------------------------------------------------------------------
    # 8. Account Requirements Check
    # -------------------------------------------------------------------------
    rule_ids.append("RULE-08-ACCOUNT-CHECK")
    if not proposal.is_own_account:
        return ScopeEvaluationResult(
            decision=ScopeDecision.DENY,
            reasons=[
                (
                    f"Testing with unconsented third-party account "
                    f"'{proposal.account_used}' is prohibited"
                ),
            ],
            rule_ids=rule_ids,
            normalized_target=normalized_target,
            payload_hash=payload_hash,
        )

    # -------------------------------------------------------------------------
    # 9. Consequential Action Detection -> NEEDS_APPROVAL
    # -------------------------------------------------------------------------
    rule_ids.append("RULE-09-CONSEQUENTIAL-APPROVAL")
    # An action is consequential if:
    # - It transmits active HTTP/network traffic to target
    # - It runs an external security tool
    # - It uses credentials or mutation
    is_consequential = (
        proposal.action_type in ("http_request", "tool_execution", "fuzz", "exploit")
        or proposal.method.upper() in ("POST", "PUT", "PATCH", "DELETE")
        or proposal.tool not in ("passive_dns", "whois", "docs_lookup")
    )

    if is_consequential:
        reasons.append("Action is consequential: requires explicit human authorization")
        return ScopeEvaluationResult(
            decision=ScopeDecision.NEEDS_APPROVAL,
            reasons=reasons,
            rule_ids=rule_ids,
            normalized_target=normalized_target,
            payload_hash=payload_hash,
        )

    # -------------------------------------------------------------------------
    # 10. Default Allow
    # -------------------------------------------------------------------------
    rule_ids.append("RULE-10-ALLOW")
    reasons.append("Action permitted by deterministic policy evaluation")
    return ScopeEvaluationResult(
        decision=ScopeDecision.ALLOW,
        reasons=reasons,
        rule_ids=rule_ids,
        normalized_target=normalized_target,
        payload_hash=payload_hash,
    )
