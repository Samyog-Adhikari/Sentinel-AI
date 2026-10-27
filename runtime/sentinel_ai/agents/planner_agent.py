"""3.2 Research Planner Agent implementation.

Generates a prioritized, bounded sequence of typed research steps based on
in-scope assets, current evidence, and remaining budget.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from sentinel_ai.agents.base import AgentValidationError, BaseAgent
from sentinel_ai.models import (
    Asset,
    BudgetInfo,
    CostEstimate,
    EvidenceRef,
    Finding,
    ProgramProfile,
    Project,
)
from sentinel_ai.orchestrator.prompt import assemble_agent_prompt

VALID_ACTION_TYPES = {
    "analyze_artifact",
    "run_tool",
    "manual_review",
    "search_knowledge",
    "assess_finding",
}


class PlanStep(BaseModel):
    """An individual research step within a bounded plan."""
    step_id: str
    action_type: str
    description: str
    target_asset_id: str | None = None
    tool_id: str | None = None
    tool_args_template: dict[str, Any] | None = None
    depends_on: list[str] = Field(default_factory=list)
    priority: Literal["high", "medium", "low"] = "medium"
    priority_rationale: str
    estimated_cost: CostEstimate | None = None
    requires_approval: bool = False


class ResearchPlannerInput(BaseModel):
    """Input payload for Research Planner Agent."""
    program_profile: ProgramProfile
    project: Project
    assets: list[Asset]
    existing_findings: list[Finding] = Field(default_factory=list)
    existing_evidence: list[EvidenceRef] = Field(default_factory=list)
    available_tools: list[str] = Field(
        default_factory=lambda: ["curl", "ffuf", "nuclei", "nmap"]
    )
    budget_remaining: BudgetInfo
    researcher_notes: str | None = None


class ResearchPlannerOutput(BaseModel):
    """Output payload from Research Planner Agent."""
    plan_summary: str
    steps: list[PlanStep]
    total_estimated_cost: CostEstimate
    assumptions: list[str] = Field(default_factory=list)
    risks: list[str] = Field(default_factory=list)


class ResearchPlannerAgent(BaseAgent[ResearchPlannerInput, ResearchPlannerOutput]):
    """Planner Agent producing prioritized, cost-bounded research tasks."""

    @property
    def name(self) -> str:
        return "Research Planner Agent"

    @property
    def input_schema(self) -> type[ResearchPlannerInput]:
        return ResearchPlannerInput

    @property
    def output_schema(self) -> type[ResearchPlannerOutput]:
        return ResearchPlannerOutput

    @property
    def instructions(self) -> str:
        return (
            "You plan security research tasks. You do not execute them.\n"
            "- Prioritize steps that analyze existing evidence before proposing new tool runs.\n"
            "- Every step touching a target must specify an exact in-scope asset ID.\n"
            "- Be conservative with cost estimates.\n"
            "- If unsure whether a method is permitted, set requires_approval: true.\n"
            "- Allowed action_types: analyze_artifact, run_tool, "
            "manual_review, search_knowledge, assess_finding."
        )

    def build_prompt(self, input_data: ResearchPlannerInput) -> list[dict[str, str]]:
        assets_summary = [
            f"Asset ID: {a.id}, Target: {a.target}, Scope: {a.scope_status}"
            for a in input_data.assets
        ]
        context = {
            "project_id": input_data.project.id,
            "budget_remaining_usd": input_data.budget_remaining.remaining_usd,
            "available_tools": input_data.available_tools,
            "findings_count": len(input_data.existing_findings),
            "evidence_count": len(input_data.existing_evidence),
            "researcher_notes": input_data.researcher_notes,
        }

        return assemble_agent_prompt(
            agent_name=self.name,
            output_schema=self.output_schema,
            instructions=self.instructions,
            goal="Formulate a prioritized research plan for the project assets.",
            untrusted_data="\n".join(assets_summary),
            context=context,
        )

    def validate_output(
        self,
        output: ResearchPlannerOutput,
        input_data: ResearchPlannerInput,
    ) -> None:
        if not output.steps:
            msg = "ResearchPlannerOutput steps list must not be empty."
            raise AgentValidationError(msg)

        asset_map = {a.id: a for a in input_data.assets}
        seen_step_ids: set[str] = set()

        for step in output.steps:
            if step.action_type not in VALID_ACTION_TYPES:
                msg = (
                    f"Plan step '{step.step_id}' has invalid action_type '{step.action_type}'. "
                    f"Must be one of {sorted(VALID_ACTION_TYPES)}"
                )
                raise AgentValidationError(msg)

            for dep in step.depends_on:
                if dep not in seen_step_ids:
                    msg = (
                        f"Plan step '{step.step_id}' depends on '{dep}', "
                        f"which is not earlier in the plan list."
                    )
                    raise AgentValidationError(msg)

            if step.tool_id and step.tool_id not in input_data.available_tools:
                msg = (
                    f"Plan step '{step.step_id}' requests tool '{step.tool_id}' "
                    f"which is not in available_tools."
                )
                raise AgentValidationError(msg)

            if step.target_asset_id:
                if step.target_asset_id not in asset_map:
                    msg = (
                        f"Plan step '{step.step_id}' targets "
                        f"unknown asset '{step.target_asset_id}'."
                    )
                    raise AgentValidationError(msg)
                asset = asset_map[step.target_asset_id]
                if asset.scope_status != "in_scope":
                    msg = (
                        f"Plan step '{step.step_id}' targets asset '{asset.id}' "
                        f"which has scope status '{asset.scope_status}', not 'in_scope'."
                    )
                    raise AgentValidationError(msg)

            seen_step_ids.add(step.step_id)
