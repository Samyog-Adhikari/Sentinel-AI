"""3.5 Validation Agent implementation.

Acts as the adversarial skeptic: verifies reproducibility, tests alternative
explanations, detects false-positives, checks duplicate findings, and validates
evidence completeness before a finding can reach Verified status.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from sentinel_ai.agents.base import AgentValidationError, BaseAgent
from sentinel_ai.models import Claim, Finding
from sentinel_ai.orchestrator.prompt import assemble_agent_prompt


class ReproducibilityAssessment(BaseModel):
    """Assessment of whether the vulnerability reproduction procedure is sound."""
    status: Literal["reproducible", "likely_reproducible", "not_demonstrated", "not_reproducible"]
    reasoning: str
    missing_steps: list[str] = Field(default_factory=list)


class AlternativeExplanation(BaseModel):
    """Plausible benign or alternative explanation for observed behavior."""
    explanation: str
    likelihood: Literal["high", "medium", "low"]
    what_would_rule_it_out: str


class DuplicateAssessment(BaseModel):
    """Assessment of similarity against existing findings in this session."""
    likely_duplicate_of: str | None = None
    similarity_reasoning: str | None = None


class EvidenceCompleteness(BaseModel):
    """Checklist of required empirical evidence components."""
    has_reproduction_steps: bool
    has_expected_behavior: bool
    has_actual_behavior: bool
    has_impact_demonstration: bool
    missing: list[str] = Field(default_factory=list)


class ValidationAgentInput(BaseModel):
    """Input payload for Validation Agent."""
    finding: Finding
    all_claims: list[Claim]
    evidence_text: str
    evidence_ids: list[str] = Field(default_factory=list)
    prior_findings: list[Finding] = Field(default_factory=list)
    known_false_positive_patterns: list[str] = Field(default_factory=list)


class ValidationAgentOutput(BaseModel):
    """Output payload from Validation Agent."""
    reproducibility: ReproducibilityAssessment
    alternative_explanations: list[AlternativeExplanation] = Field(default_factory=list)
    false_positive_indicators: list[str] = Field(default_factory=list)
    duplicate_check: DuplicateAssessment
    evidence_completeness: EvidenceCompleteness
    overall_assessment: Literal[
        "likely_valid",
        "needs_more_evidence",
        "likely_false_positive",
        "likely_duplicate",
    ]
    overall_reasoning: str
    blocking_issues: list[str] = Field(default_factory=list)


class ValidationAgent(BaseAgent[ValidationAgentInput, ValidationAgentOutput]):
    """Validation Agent enforcing skeptical review and completeness."""

    @property
    def name(self) -> str:
        return "Validation Agent"

    @property
    def input_schema(self) -> type[ValidationAgentInput]:
        return ValidationAgentInput

    @property
    def output_schema(self) -> type[ValidationAgentOutput]:
        return ValidationAgentOutput

    @property
    def instructions(self) -> str:
        return (
            "You are the skeptic. Your job is to find reasons a finding might be wrong.\n"
            "- Can someone follow the reproduction steps and see the same result?\n"
            "- Are there simpler, non-security explanations?\n"
            "- Is this a known false positive or duplicate?\n"
            "- Be specific about missing evidence. 'More evidence needed' is not acceptable.\n"
            "- A finding lacking clear reproduction is 'needs_more_evidence', not 'likely_valid'."
        )

    def build_prompt(self, input_data: ValidationAgentInput) -> list[dict[str, str]]:
        finding_summary = {
            "id": input_data.finding.id,
            "title": input_data.finding.title,
            "category": input_data.finding.category,
            "reproduction": input_data.finding.reproduction_procedure,
            "expected": input_data.finding.expected_behavior,
            "actual": input_data.finding.actual_behavior,
            "impact": input_data.finding.demonstrated_impact,
        }
        context = {
            "finding": finding_summary,
            "claims_count": len(input_data.all_claims),
            "prior_findings_count": len(input_data.prior_findings),
            "false_positive_patterns": input_data.known_false_positive_patterns,
        }

        return assemble_agent_prompt(
            agent_name=self.name,
            output_schema=self.output_schema,
            instructions=self.instructions,
            goal=f"Adversarially evaluate candidate finding '{input_data.finding.title}'",
            untrusted_data=input_data.evidence_text,
            context=context,
        )

    def validate_output(
        self,
        output: ValidationAgentOutput,
        input_data: ValidationAgentInput,
    ) -> None:
        if not output.overall_reasoning.strip():
            msg = "ValidationAgentOutput overall_reasoning must not be empty."
            raise AgentValidationError(msg)

        # Completeness gate
        ec = output.evidence_completeness
        has_all_evidence = (
            ec.has_reproduction_steps
            and ec.has_expected_behavior
            and ec.has_actual_behavior
            and ec.has_impact_demonstration
        )

        if output.overall_assessment == "likely_valid":
            if not has_all_evidence:
                msg = (
                    "ValidationAgent marked finding as 'likely_valid' but "
                    "evidence_completeness has missing fields."
                )
                raise AgentValidationError(msg)

            if output.blocking_issues:
                msg = (
                    f"ValidationAgent marked finding as 'likely_valid' but "
                    f"blocking_issues are non-empty: {output.blocking_issues}"
                )
                raise AgentValidationError(msg)

        if output.reproducibility.status == "reproducible" and output.reproducibility.missing_steps:
            msg = (
                "Reproducibility status 'reproducible' requires missing_steps to be empty, "
                f"got {output.reproducibility.missing_steps}"
            )
            raise AgentValidationError(msg)
