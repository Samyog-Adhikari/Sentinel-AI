"""Sentinel AI Orchestration and Agent Core.

Components:
- ModelAdapter, MockModelAdapter, CostTracker
- 3-Region Prompt Builder
- OrchestratorEngine with Task Graph & Concurrency Control
"""

from __future__ import annotations

from sentinel_ai.orchestrator.adapter import (
    BudgetExceededError,
    CostTracker,
    MockModelAdapter,
    ModelAdapter,
    ModelOutputParseError,
)
from sentinel_ai.orchestrator.engine import (
    OrchestrationError,
    OrchestratorEngine,
)
from sentinel_ai.orchestrator.prompt import (
    MANDATORY_SAFETY_RULES,
    assemble_agent_prompt,
    build_data_region,
    build_system_region,
    build_task_region,
)

__all__ = [
    "MANDATORY_SAFETY_RULES",
    "BudgetExceededError",
    "CostTracker",
    "MockModelAdapter",
    "ModelAdapter",
    "ModelOutputParseError",
    "OrchestrationError",
    "OrchestratorEngine",
    "assemble_agent_prompt",
    "build_data_region",
    "build_system_region",
    "build_task_region",
]
