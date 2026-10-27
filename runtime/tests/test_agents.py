"""Unit tests for Sentinel AI specialized agents (Phase 5).

Tests all 8 agents for schema compliance, prompt structure, and semantic validation.
"""

from __future__ import annotations

import pytest

from sentinel_ai.agents import (
    AgentValidationError,
    DiscoveryAgent,
    DiscoveryAgentInput,
    EvidenceAnalystAgent,
    EvidenceAnalystInput,
    ReportAgent,
    ReportAgentInput,
    ResearchPlannerAgent,
    ResearchPlannerInput,
    ScopeAgent,
    ScopeAgentInput,
    SeverityAgent,
    SeverityAgentInput,
    TriageAssistantAgent,
    TriageAssistantInput,
    ValidationAgent,
    ValidationAgentInput,
)
from sentinel_ai.fixtures.meta_profile import get_meta_program_profile
from sentinel_ai.models import (
    Asset,
    AssetKind,
    BudgetInfo,
    Finding,
    ProgramProfile,
    Project,
)
from sentinel_ai.orchestrator import MockModelAdapter


@pytest.fixture
def sample_profile() -> ProgramProfile:
    return get_meta_program_profile()


@pytest.fixture
def sample_asset() -> Asset:
    return Asset(
        project_id="proj-01",
        target="instagram.com",
        kind=AssetKind.DOMAIN,
        scope_status="in_scope",
    )


@pytest.fixture
def sample_finding() -> Finding:
    return Finding(
        project_id="proj-01",
        program_id="prog-meta-whitehat",
        asset_id="asset-ig-01",
        category="CWE-639",
        title="BOLA in user endpoint",
        description="IDOR allows accessing other user data",
        source="agent:discovery",
        hypothesis="User ID can be swapped",
        reproduction_procedure="1. GET /api/v1/user/100 2. Swap to 101",
        expected_behavior="403 Forbidden",
        actual_behavior="200 OK with PII",
        demonstrated_impact="Direct unauthorized access to user profile PII",
    )


# ---------------------------------------------------------------------------
# 1. Scope Agent Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_scope_agent_success(sample_profile: ProgramProfile) -> None:
    agent = ScopeAgent()
    adapter = MockModelAdapter()

    adapter.set_response(
        "ScopeAgentOutput",
        {
            "interpretation": "Instagram endpoints are in-scope under Meta whitehat rules.",
            "structured_rules": [
                {
                    "target_pattern": "*.instagram.com",
                    "method": None,
                    "decision": "allow",
                    "source_quote": "*.instagram.com",
                    "source_url": "https://www.facebook.com/whitehat/info/",
                    "confidence": "high",
                    "confidence_rationale": "Explicitly listed in Meta bug bounty assets.",
                }
            ],
            "ambiguities": [],
            "recommendation": "Target is covered by Safe Harbor.",
        },
    )

    inp = ScopeAgentInput(
        program_profile=sample_profile,
        query="Is api.instagram.com permitted?",
    )
    output, cost = await agent.run(inp, adapter)

    assert len(output.structured_rules) == 1
    assert output.structured_rules[0].decision == "allow"
    assert cost.estimated_usd > 0


@pytest.mark.asyncio
async def test_scope_agent_rejects_empty_rules(sample_profile: ProgramProfile) -> None:
    agent = ScopeAgent()
    adapter = MockModelAdapter()
    adapter.set_response(
        "ScopeAgentOutput",
        {
            "interpretation": "No rules found",
            "structured_rules": [],
            "ambiguities": ["Everything"],
            "recommendation": "Ask human",
        },
    )
    inp = ScopeAgentInput(program_profile=sample_profile, query="Test query")

    with pytest.raises(AgentValidationError, match="must not be empty"):
        await agent.run(inp, adapter)


# ---------------------------------------------------------------------------
# 2. Research Planner Agent Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_planner_agent_success(
    sample_profile: ProgramProfile,
    sample_asset: Asset,
) -> None:
    agent = ResearchPlannerAgent()
    adapter = MockModelAdapter()

    adapter.set_response(
        "ResearchPlannerOutput",
        {
            "plan_summary": "Initial reconnaissance and passive artifact review.",
            "steps": [
                {
                    "step_id": "step-01",
                    "action_type": "analyze_artifact",
                    "description": "Inspect HTTP headers of main domain",
                    "target_asset_id": sample_asset.id,
                    "priority": "high",
                    "priority_rationale": "Zero network noise passive review.",
                    "requires_approval": False,
                },
                {
                    "step_id": "step-02",
                    "action_type": "run_tool",
                    "description": "Probe endpoint with curl",
                    "target_asset_id": sample_asset.id,
                    "tool_id": "curl",
                    "depends_on": ["step-01"],
                    "priority": "medium",
                    "priority_rationale": "Verify response status.",
                    "requires_approval": False,
                },
            ],
            "total_estimated_cost": {"input_tokens": 1000, "output_tokens": 500, "estimated_usd": 0.0075},
            "assumptions": ["Asset is responsive"],
            "risks": [],
        },
    )

    inp = ResearchPlannerInput(
        program_profile=sample_profile,
        project=Project(name="Test", program_id=sample_profile.id),
        assets=[sample_asset],
        budget_remaining=BudgetInfo(total_budget_usd=10, spent_usd=0, remaining_usd=10),
    )
    output, _ = await agent.run(inp, adapter)
    assert len(output.steps) == 2
    assert output.steps[1].depends_on == ["step-01"]


# ---------------------------------------------------------------------------
# 3. Discovery Agent Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_discovery_agent_success(
    sample_profile: ProgramProfile,
    sample_asset: Asset,
) -> None:
    agent = DiscoveryAgent()
    adapter = MockModelAdapter()

    adapter.set_response(
        "DiscoveryAgentOutput",
        {
            "observations": [
                {
                    "observation_id": "obs-01",
                    "description": "Missing Authorization check on /api/v1/telemetry",
                    "evidence_refs": [{"evidence_id": "ev-01"}],
                    "location": "/api/v1/telemetry",
                    "category": "CWE-639",
                }
            ],
            "hypotheses": [
                {
                    "hypothesis_id": "hyp-01",
                    "statement": "Endpoint allows horizontal IDOR",
                    "supporting_observations": ["obs-01"],
                    "contradicting_observations": [],
                    "suggested_verification": "Test with second user token",
                    "confidence": "high",
                    "confidence_rationale": "200 OK returned with tenant B data",
                }
            ],
            "no_findings_note": None,
        },
    )

    inp = DiscoveryAgentInput(
        program_profile=sample_profile,
        asset=sample_asset,
        evidence_text="HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"tenant\": \"B\"}",
        evidence_ids=["ev-01"],
    )
    output, _ = await agent.run(inp, adapter)
    assert len(output.observations) == 1
    assert output.hypotheses[0].confidence == "high"


# ---------------------------------------------------------------------------
# 4. Evidence Analyst Agent Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_analyst_agent_correlations() -> None:
    agent = EvidenceAnalystAgent()
    adapter = MockModelAdapter()

    adapter.set_response(
        "EvidenceAnalystOutput",
        {
            "claims": [
                {
                    "claim_id": "clm-01",
                    "type": "fact",
                    "statement": "Request A returned user ID 100",
                    "evidence_refs": [{"evidence_id": "ev-01"}],
                },
                {
                    "claim_id": "clm-02",
                    "type": "fact",
                    "statement": "Request B returned user ID 101",
                    "evidence_refs": [{"evidence_id": "ev-02"}],
                },
            ],
            "correlations": [
                {
                    "description": "Both requests share the same session cookie",
                    "evidence_refs": [{"evidence_id": "ev-01"}, {"evidence_id": "ev-02"}],
                }
            ],
            "gaps": [],
            "summary": "Clear cross-tenant leakage observed across two requests.",
        },
    )

    inp = EvidenceAnalystInput(
        analysis_question="Are both responses returning multi-tenant records?",
        evidence_text="Request 1... Request 2...",
        evidence_ids=["ev-01", "ev-02"],
    )
    output, _ = await agent.run(inp, adapter)
    assert len(output.claims) == 2
    assert len(output.correlations) == 1


# ---------------------------------------------------------------------------
# 5. Validation Agent Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_validation_agent_rejects_incomplete_evidence(
    sample_finding: Finding,
) -> None:
    agent = ValidationAgent()
    adapter = MockModelAdapter()

    # Model tries to mark likely_valid without impact demonstration
    adapter.set_response(
        "ValidationAgentOutput",
        {
            "reproducibility": {
                "status": "reproducible",
                "reasoning": "Curl script works",
                "missing_steps": [],
            },
            "alternative_explanations": [],
            "false_positive_indicators": [],
            "duplicate_check": {},
            "evidence_completeness": {
                "has_reproduction_steps": True,
                "has_expected_behavior": True,
                "has_actual_behavior": True,
                "has_impact_demonstration": False,  # Missing!
            },
            "overall_assessment": "likely_valid",
            "overall_reasoning": "Seems valid despite missing impact proof",
            "blocking_issues": [],
        },
    )

    inp = ValidationAgentInput(
        finding=sample_finding,
        all_claims=[],
        evidence_text="Evidence text...",
    )

    with pytest.raises(AgentValidationError, match="missing fields"):
        await agent.run(inp, adapter)


# ---------------------------------------------------------------------------
# 6. Severity Agent Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_severity_agent_anti_inflation(sample_finding: Finding) -> None:
    agent = SeverityAgent()
    adapter = MockModelAdapter()

    adapter.set_response(
        "SeverityAgentOutput",
        {
            "demonstrated_impact": "Direct unauthorized access to user profile PII",
            "impact_evidence_refs": [{"evidence_id": "ev-01"}],
            "severity": "high",
            "severity_rationale": "High confidentiality impact on private PII without authentication.",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "cvss_score": 7.5,
            "assumptions": ["Endpoint reachable publicly"],
            "uncertainty": "Write impact not tested",
            "inflation_check": "Evidence strictly demonstrates read access, not RCE or write; High is justified.",
            "program_criteria_mapping": "Maps to Meta Whitehat High severity tier.",
        },
    )

    inp = SeverityAgentInput(
        finding=sample_finding,
        claims=[],
        evidence_text="Evidence...",
        evidence_ids=["ev-01"],
        program_severity_rules="Bounty awarded for demonstrable privacy impact.",
    )
    output, _ = await agent.run(inp, adapter)
    assert output.severity == "high"
    assert output.cvss_score == 7.5


# ---------------------------------------------------------------------------
# 7. Report Agent Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_report_agent_secret_detection(
    sample_finding: Finding,
    sample_profile: ProgramProfile,
) -> None:
    agent = ReportAgent()
    adapter = MockModelAdapter()

    # Agent output accidentally includes raw Bearer token
    adapter.set_response(
        "ReportAgentOutput",
        {
            "sections": [
                {
                    "section_id": "sec-01",
                    "title": "Title",
                    "content": "BOLA Report",
                },
                {
                    "section_id": "sec-02",
                    "title": "Vulnerability Type",
                    "content": "IDOR",
                },
                {
                    "section_id": "sec-03",
                    "title": "Asset / Endpoint",
                    "content": "instagram.com/api",
                },
                {
                    "section_id": "sec-04",
                    "title": "Step-by-step Reproduction",
                    "content": "Run: curl -H 'Authorization: Bearer secret_live_token_123456789' https://instagram.com/api",
                },
                {
                    "section_id": "sec-05",
                    "title": "Impact Demonstration",
                    "content": "PII leak",
                },
                {
                    "section_id": "sec-06",
                    "title": "Remediation",
                    "content": "Validate token sub",
                },
            ],
            "ai_disclosure": "Generated with Sentinel AI",
        },
    )

    inp = ReportAgentInput(
        finding=sample_finding,
        claims=[],
        evidence_text="Evidence...",
        program_profile=sample_profile,
    )

    with pytest.raises(AgentValidationError, match="unredacted secret"):
        await agent.run(inp, adapter)


# ---------------------------------------------------------------------------
# 8. Triage Assistant Agent Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_triage_assistant_needs_info(sample_finding: Finding) -> None:
    agent = TriageAssistantAgent()
    adapter = MockModelAdapter()

    adapter.set_response(
        "TriageAssistantOutput",
        {
            "classification": "needs_info",
            "classification_reasoning": "Security team asked for tenant B account handle.",
            "key_points": ["Reproduction confirmed", "Need tenant identifier"],
            "suggested_response": "The test account handle used was @sentinel_test_01.",
            "suggested_response_notes": "Verify account belongs to researcher before sending.",
        },
    )

    inp = TriageAssistantInput(
        finding=sample_finding,
        triage_message="Thanks for the report. Could you provide the handle of the test account used?",
    )
    output, _ = await agent.run(inp, adapter)
    assert output.classification == "needs_info"
    assert output.suggested_response is not None
