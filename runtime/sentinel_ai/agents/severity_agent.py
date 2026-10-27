"""3.6 Severity Agent implementation.

Assesses demonstrated security impact and assigns evidence-grounded severity
based on program bug bounty criteria, CVSS 3.1, and an anti-inflation check.
"""

from __future__ import annotations

import re

from pydantic import BaseModel, Field

from sentinel_ai.agents.base import AgentValidationError, BaseAgent
from sentinel_ai.models import Claim, EvidenceRef, Finding, SeverityLevel
from sentinel_ai.orchestrator.prompt import assemble_agent_prompt

CVSS_V31_REGEX = re.compile(
    r"^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]"
)


class SeverityAgentInput(BaseModel):
    """Input payload for Severity Agent."""
    finding: Finding
    claims: list[Claim]
    evidence_text: str
    evidence_ids: list[str] = Field(default_factory=list)
    program_severity_rules: str
    program_reward_criteria: str | None = None


class SeverityAgentOutput(BaseModel):
    """Output payload from Severity Agent."""
    demonstrated_impact: str
    impact_evidence_refs: list[EvidenceRef] = Field(min_length=1)
    severity: SeverityLevel
    severity_rationale: str
    cvss_vector: str | None = None
    cvss_score: float | None = None
    cvss_rationale: str | None = None
    assumptions: list[str] = Field(default_factory=list)
    uncertainty: str
    inflation_check: str
    program_criteria_mapping: str


class SeverityAgent(BaseAgent[SeverityAgentInput, SeverityAgentOutput]):
    """Severity Agent determining grounded impact without inflation."""

    @property
    def name(self) -> str:
        return "Severity Agent"

    @property
    def input_schema(self) -> type[SeverityAgentInput]:
        return SeverityAgentInput

    @property
    def output_schema(self) -> type[SeverityAgentOutput]:
        return SeverityAgentOutput

    @property
    def instructions(self) -> str:
        return (
            "You assess severity based on demonstrated impact, not theoretical maximums.\n"
            "- Use the program's published criteria first, CVSS second.\n"
            "- State your assumptions explicitly.\n"
            "- Anti-inflation check is mandatory: ask whether the empirical evidence "
            "actually proves the severity rating. If not, lower it.\n"
            "- Uncertainty must be stated clearly."
        )

    def build_prompt(self, input_data: SeverityAgentInput) -> list[dict[str, str]]:
        context = {
            "finding_title": input_data.finding.title,
            "category": input_data.finding.category,
            "program_rules": input_data.program_severity_rules,
            "reward_criteria": input_data.program_reward_criteria,
            "claims_count": len(input_data.claims),
        }

        return assemble_agent_prompt(
            agent_name=self.name,
            output_schema=self.output_schema,
            instructions=self.instructions,
            goal=f"Assess demonstrated impact and severity for '{input_data.finding.title}'",
            untrusted_data=input_data.evidence_text,
            context=context,
        )

    def validate_output(
        self,
        output: SeverityAgentOutput,
        input_data: SeverityAgentInput,
    ) -> None:
        if not output.impact_evidence_refs:
            msg = "SeverityAgentOutput impact_evidence_refs must not be empty."
            raise AgentValidationError(msg)

        if not output.severity_rationale.strip():
            msg = "SeverityAgentOutput severity_rationale must not be empty."
            raise AgentValidationError(msg)

        if not output.inflation_check.strip():
            msg = "SeverityAgentOutput inflation_check must be non-empty."
            raise AgentValidationError(msg)

        # CVSS 3.1 validation
        if output.cvss_vector and not CVSS_V31_REGEX.search(
            output.cvss_vector,
        ):
            msg = (
                f"Invalid CVSS 3.1 vector format: '{output.cvss_vector}'. "
                "Must begin with CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:..."
            )
            raise AgentValidationError(msg)

        # Check evidence citations exist
        if input_data.evidence_ids:
            valid_ids = set(input_data.evidence_ids)
            for ref in output.impact_evidence_refs:
                if ref.evidence_id not in valid_ids:
                    msg = (
                        f"SeverityAgent cites unknown evidence '{ref.evidence_id}'."
                    )
                    raise AgentValidationError(msg)
