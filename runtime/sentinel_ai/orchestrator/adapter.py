"""Model adapter interface, cost metering, and mock adapter.

Enforces:
- Structured output completion
- Token and USD cost tracking
- Hard budget enforcement
- Deterministic mock adapter for unit and integration testing
"""

from __future__ import annotations

from typing import Any, Protocol, TypeVar

from pydantic import BaseModel, ValidationError

from sentinel_ai.models import CostEstimate

T = TypeVar("T", bound=BaseModel)


class BudgetExceededError(Exception):
    """Raised when a proposed model call would exceed remaining session budget."""


class ModelOutputParseError(Exception):
    """Raised when the raw model output fails to parse into the required Pydantic schema."""


class ModelAdapter(Protocol):
    """Protocol for LLM provider adapters."""

    async def complete(
        self,
        messages: list[dict[str, str]],
        schema: type[T],
        budget_remaining: float | None = None,
    ) -> tuple[T, CostEstimate]:
        """Execute model call, validate output schema, and meter tokens/cost."""
        ...


class CostTracker:
    """Meters token consumption and calculated cost in USD.

    Default rates: $2.50 / 1M input tokens, $10.00 / 1M output tokens.
    """

    def __init__(
        self,
        price_per_m_input: float = 2.50,
        price_per_m_output: float = 10.00,
    ) -> None:
        self.price_per_m_input = price_per_m_input
        self.price_per_m_output = price_per_m_output
        self.total_input_tokens: int = 0
        self.total_output_tokens: int = 0
        self.total_cost_usd: float = 0.0

    def calculate_cost(self, input_tokens: int, output_tokens: int) -> CostEstimate:
        input_cost = (input_tokens / 1_000_000.0) * self.price_per_m_input
        output_cost = (output_tokens / 1_000_000.0) * self.price_per_m_output
        total = round(input_cost + output_cost, 6)

        self.total_input_tokens += input_tokens
        self.total_output_tokens += output_tokens
        self.total_cost_usd = round(self.total_cost_usd + total, 6)

        return CostEstimate(
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            estimated_usd=total,
        )


class MockModelAdapter:
    """Deterministic mock adapter for testing without external API calls or network."""

    def __init__(
        self,
        default_responses: dict[str, dict[str, Any]] | None = None,
        cost_tracker: CostTracker | None = None,
    ) -> None:
        self.responses: dict[str, dict[str, Any]] = default_responses or {}
        self.history: list[tuple[list[dict[str, str]], str]] = []
        self.cost_tracker = cost_tracker or CostTracker()

    def set_response(self, schema_name: str, response_data: dict[str, Any]) -> None:
        """Register a fixture response for a specific schema or agent."""
        self.responses[schema_name] = response_data

    async def complete(
        self,
        messages: list[dict[str, str]],
        schema: type[T],
        budget_remaining: float | None = None,
    ) -> tuple[T, CostEstimate]:
        # Track history
        schema_name = schema.__name__
        self.history.append((messages, schema_name))

        # Approximate token usage (chars / 4)
        input_chars = sum(len(m.get("content", "")) for m in messages)
        est_input_tokens = max(1, input_chars // 4)
        est_output_tokens = 250

        # Calculate estimated cost
        cost = self.cost_tracker.calculate_cost(est_input_tokens, est_output_tokens)

        # Budget check
        if budget_remaining is not None and cost.estimated_usd > budget_remaining:
            raise BudgetExceededError(
                f"Estimated call cost ${cost.estimated_usd:.4f} exceeds "
                f"remaining budget of ${budget_remaining:.4f}"
            )

        # Fetch configured response
        if schema_name not in self.responses:
            raise ModelOutputParseError(
                f"No mock response registered for schema '{schema_name}'"
            )

        data = self.responses[schema_name]
        try:
            instance = schema.model_validate(data)
            return instance, cost
        except ValidationError as e:
            raise ModelOutputParseError(
                f"Mock response for '{schema_name}' failed Pydantic validation: {e}"
            ) from e
