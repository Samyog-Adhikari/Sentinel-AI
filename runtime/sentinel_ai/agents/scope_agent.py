"""3.1 Scope Agent implementation.

Interprets ambiguous program rules in natural language to assist the
deterministic scope engine. Translates text into candidate rules for human review.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from sentinel_ai.agents.base import AgentValidationError, BaseAgent
from sentinel_ai.models import EvidenceRef, ProgramProfile
from sentinel_ai.orchestrator.prompt import assemble_agent_prompt


class RuleCandidate(BaseModel):
    """Structured scope rule candidate parsed from natural language policy."""
    target_pattern: str | None = None
    method: str | None = None
    decision: Literal["allow", "deny", "needs_human"]
    source_quote: str
    source_url: str = ""
    confidence: Literal["high", "medium", "low"]
    confidence_rationale: str


class ScopeAgentInput(BaseModel):
    """Input payload for Scope Agent."""
    program_profile: ProgramProfile
    query: str
    context_evidence: list[EvidenceRef] = Field(default_factory=list)


class ScopeAgentOutput(BaseModel):
    """Output payload from Scope Agent."""
    interpretation: str
    structured_rules: list[RuleCandidate]
    ambiguities: list[str] = Field(default_factory=list)
    recommendation: str


class ScopeAgent(BaseAgent[ScopeAgentInput, ScopeAgentOutput]):
    """Scope Agent extracting testable rules from ambiguous policy language."""

    @property
    def name(self) -> str:
        return "Scope Agent"

    @property
    def input_schema(self) -> type[ScopeAgentInput]:
        return ScopeAgentInput

    @property
    def output_schema(self) -> type[ScopeAgentOutput]:
        return ScopeAgentOutput

    @property
    def instructions(self) -> str:
        return (
            "You are reading a bug bounty program's published rules. "
            "Your job is to extract precise, testable scope rules from the text.\n"
            "- If the text is ambiguous, say so. Never guess a permissive interpretation.\n"
            "- Quote the exact source text for every rule you extract.\n"
            "- You do not decide what is allowed. You prepare candidates for human review."
        )

    def build_prompt(self, input_data: ScopeAgentInput) -> list[dict[str, str]]:
        policy_snippets = [
            f"Program: {input_data.program_profile.name}",
            f"Official URL: {input_data.program_profile.official_url or 'N/A'}",
            f"In-scope items: {', '.join(input_data.program_profile.assets_in_scope)}",
            f"Out-of-scope items: {', '.join(input_data.program_profile.assets_out_of_scope)}",
            f"Prohibited methods: {', '.join(input_data.program_profile.methods_prohibited)}",
            f"Automation notes: {input_data.program_profile.automation.notes or 'None'}",
            f"Accounts: {input_data.program_profile.accounts.requirements}",
            f"Severity rules: {input_data.program_profile.severity_rules or 'None'}",
            f"Disclosure: {input_data.program_profile.disclosure_rules or 'None'}",
        ]
        untrusted_policy_text = "\n".join(policy_snippets)

        return assemble_agent_prompt(
            agent_name=self.name,
            output_schema=self.output_schema,
            instructions=self.instructions,
            goal=f"Analyze policy rule query: '{input_data.query}'",
            untrusted_data=untrusted_policy_text,
            context={"query": input_data.query},
        )

    def validate_output(self, output: ScopeAgentOutput, input_data: ScopeAgentInput) -> None:
        if not output.structured_rules:
            msg = "ScopeAgentOutput structured_rules must not be empty."
            raise AgentValidationError(msg)

        for rule in output.structured_rules:
            if rule.target_pattern is None and rule.method is None:
                msg = "RuleCandidate cannot have both target_pattern and method as null."
                raise AgentValidationError(msg)

            if rule.confidence != "high" and rule.decision != "needs_human":
                msg = (
                    f"RuleCandidate with confidence '{rule.confidence}' "
                    f"must have decision 'needs_human', got '{rule.decision}'."
                )
                raise AgentValidationError(msg)
