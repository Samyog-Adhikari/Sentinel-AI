"""3.7 Report Agent implementation.

Generates an evidence-grounded vulnerability report draft matching the bug
bounty program's required template, embedding citations, AI disclosures,
and scanning for unredacted secrets.
"""

from __future__ import annotations

import re

from pydantic import BaseModel, Field

from sentinel_ai.agents.base import AgentValidationError, BaseAgent
from sentinel_ai.models import Claim, EvidenceRef, Finding, ProgramProfile
from sentinel_ai.orchestrator.prompt import assemble_agent_prompt

RAW_SECRET_PATTERNS = [
    re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"ghp_[A-Za-z0-9]{36}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ey[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*"),  # JWT
]


class ReportSection(BaseModel):
    """A distinct Markdown section within the final report."""
    section_id: str
    title: str
    content: str
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    claims_used: list[str] = Field(default_factory=list)


class ReportAgentInput(BaseModel):
    """Input payload for Report Agent."""
    finding: Finding
    claims: list[Claim]
    evidence_text: str
    evidence_ids: list[str] = Field(default_factory=list)
    required_sections: list[str] = Field(
        default_factory=lambda: [
            "Title",
            "Vulnerability Type",
            "Asset / Endpoint",
            "Step-by-step Reproduction",
            "Impact Demonstration",
            "Remediation",
        ]
    )
    program_profile: ProgramProfile


class ReportAgentOutput(BaseModel):
    """Output payload from Report Agent."""
    sections: list[ReportSection]
    unsupported_claims: list[str] = Field(default_factory=list)
    missing_template_fields: list[str] = Field(default_factory=list)
    ai_disclosure: str = "This report was generated with assistance from Sentinel AI local runtime."
    quality_notes: list[str] = Field(default_factory=list)


class ReportAgent(BaseAgent[ReportAgentInput, ReportAgentOutput]):
    """Report Agent drafting reproducible, evidence-linked vulnerability reports."""

    @property
    def name(self) -> str:
        return "Report Agent"

    @property
    def input_schema(self) -> type[ReportAgentInput]:
        return ReportAgentInput

    @property
    def output_schema(self) -> type[ReportAgentOutput]:
        return ReportAgentOutput

    @property
    def instructions(self) -> str:
        return (
            "Write a formal vulnerability disclosure report using ONLY the provided evidence "
            "and validated claims. Do not add assumptions or claims not in the input.\n"
            "- Fill every required template section.\n"
            "- Reproduction steps must be numbered, exact, and reproducible.\n"
            "- Always cite evidence IDs in evidence_refs.\n"
            "- Include the AI disclosure statement."
        )

    def build_prompt(self, input_data: ReportAgentInput) -> list[dict[str, str]]:
        context = {
            "finding_title": input_data.finding.title,
            "category": input_data.finding.category,
            "required_sections": input_data.required_sections,
            "program_name": input_data.program_profile.name,
            "disclosure_policy": input_data.program_profile.disclosure_rules,
        }

        return assemble_agent_prompt(
            agent_name=self.name,
            output_schema=self.output_schema,
            instructions=self.instructions,
            goal=f"Draft report for verified finding '{input_data.finding.title}'",
            untrusted_data=input_data.evidence_text,
            context=context,
        )

    def validate_output(
        self,
        output: ReportAgentOutput,
        input_data: ReportAgentInput,
    ) -> None:
        if not output.ai_disclosure.strip():
            msg = "ReportAgentOutput ai_disclosure must not be empty."
            raise AgentValidationError(msg)

        section_titles = {s.title.lower() for s in output.sections}
        for req in input_data.required_sections:
            if req.lower() not in section_titles and req not in output.missing_template_fields:
                msg = (
                    f"Report is missing required section '{req}' and it is not "
                    "listed in missing_template_fields."
                )
                raise AgentValidationError(msg)

        # Check evidence citations
        if input_data.evidence_ids:
            valid_ids = set(input_data.evidence_ids)
            for sec in output.sections:
                for ref in sec.evidence_refs:
                    if ref.evidence_id not in valid_ids:
                        msg = (
                            f"Report section '{sec.title}' cites "
                            f"unknown evidence '{ref.evidence_id}'."
                        )
                        raise AgentValidationError(msg)

        # Secret scan on generated text
        for sec in output.sections:
            for pattern in RAW_SECRET_PATTERNS:
                if pattern.search(sec.content):
                    msg = (
                        f"Report section '{sec.title}' contains potential unredacted secret "
                        f"matching pattern {pattern.pattern}."
                    )
                    raise AgentValidationError(msg)
