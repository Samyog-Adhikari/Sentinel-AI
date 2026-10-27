"""Abstract Base Class for all Sentinel AI agents.

Enforces:
- Typed input and output schemas (Pydantic)
- Standard 3-region quarantined prompt generation
- Validation before and after model invocation
- Disabling tool calling at provider level
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Generic, TypeVar

from pydantic import BaseModel

from sentinel_ai.models import CostEstimate

if TYPE_CHECKING:
    from sentinel_ai.orchestrator.adapter import ModelAdapter

InputT = TypeVar("InputT", bound=BaseModel)
OutputT = TypeVar("OutputT", bound=BaseModel)


class AgentValidationError(Exception):
    """Raised when an agent's output violates semantic validation rules."""


class BaseAgent(ABC, Generic[InputT, OutputT]):
    """Base class for all Sentinel AI specialized agents."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Name of the agent (e.g. 'Scope Agent')."""
        ...

    @property
    @abstractmethod
    def input_schema(self) -> type[InputT]:
        """Pydantic model class for input."""
        ...

    @property
    @abstractmethod
    def output_schema(self) -> type[OutputT]:
        """Pydantic model class for output."""
        ...

    @property
    @abstractmethod
    def instructions(self) -> str:
        """Key instructions for the task region."""
        ...

    @abstractmethod
    def build_prompt(self, input_data: InputT) -> list[dict[str, str]]:
        """Construct the 3-region prompt messages from input data."""
        ...

    @abstractmethod
    def validate_output(self, output: OutputT, input_data: InputT) -> None:
        """Enforce semantic validation rules specific to this agent.

        Raises AgentValidationError if rules are violated.
        """
        ...

    async def run(
        self,
        input_data: InputT,
        adapter: ModelAdapter,
        budget_remaining: float | None = None,
    ) -> tuple[OutputT, CostEstimate]:
        """Execute agent workflow: build prompt, call adapter, validate output."""
        # Validate input schema
        if not isinstance(input_data, self.input_schema):
            input_data = self.input_schema.model_validate(input_data)

        # Assemble quarantined 3-region prompt
        messages = self.build_prompt(input_data)

        # Call model adapter with output schema constraint
        output, cost = await adapter.complete(
            messages=messages,
            schema=self.output_schema,
            budget_remaining=budget_remaining,
        )

        # Execute semantic domain validation rules
        self.validate_output(output, input_data)

        return output, cost
