"""Sentinel AI 8 Specialized Agents.

Exported agents:
1. ScopeAgent (3.1)
2. ResearchPlannerAgent (3.2)
3. DiscoveryAgent (3.3)
4. EvidenceAnalystAgent (3.4)
5. ValidationAgent (3.5)
6. SeverityAgent (3.6)
7. ReportAgent (3.7)
8. TriageAssistantAgent (3.8)
"""

from __future__ import annotations

from sentinel_ai.agents.analyst_agent import (
    Correlation,
    EvidenceAnalystAgent,
    EvidenceAnalystInput,
    EvidenceAnalystOutput,
    Gap,
)
from sentinel_ai.agents.base import AgentValidationError, BaseAgent
from sentinel_ai.agents.discovery_agent import (
    DiscoveryAgent,
    DiscoveryAgentInput,
    DiscoveryAgentOutput,
    Hypothesis,
    Observation,
)
from sentinel_ai.agents.planner_agent import (
    PlanStep,
    ResearchPlannerAgent,
    ResearchPlannerInput,
    ResearchPlannerOutput,
)
from sentinel_ai.agents.report_agent import (
    ReportAgent,
    ReportAgentInput,
    ReportAgentOutput,
    ReportSection,
)
from sentinel_ai.agents.scope_agent import (
    RuleCandidate,
    ScopeAgent,
    ScopeAgentInput,
    ScopeAgentOutput,
)
from sentinel_ai.agents.severity_agent import (
    SeverityAgent,
    SeverityAgentInput,
    SeverityAgentOutput,
)
from sentinel_ai.agents.triage_agent import (
    TriageAssistantAgent,
    TriageAssistantInput,
    TriageAssistantOutput,
)
from sentinel_ai.agents.validation_agent import (
    AlternativeExplanation,
    DuplicateAssessment,
    EvidenceCompleteness,
    ReproducibilityAssessment,
    ValidationAgent,
    ValidationAgentInput,
    ValidationAgentOutput,
)

__all__ = [
    "AgentValidationError",
    "AlternativeExplanation",
    "BaseAgent",
    "Correlation",
    "DiscoveryAgent",
    "DiscoveryAgentInput",
    "DiscoveryAgentOutput",
    "DuplicateAssessment",
    "EvidenceAnalystAgent",
    "EvidenceAnalystInput",
    "EvidenceAnalystOutput",
    "EvidenceCompleteness",
    "Gap",
    "Hypothesis",
    "Observation",
    "PlanStep",
    "ReportAgent",
    "ReportAgentInput",
    "ReportAgentOutput",
    "ReportSection",
    "ReproducibilityAssessment",
    "ResearchPlannerAgent",
    "ResearchPlannerInput",
    "ResearchPlannerOutput",
    "RuleCandidate",
    "ScopeAgent",
    "ScopeAgentInput",
    "ScopeAgentOutput",
    "SeverityAgent",
    "SeverityAgentInput",
    "SeverityAgentOutput",
    "TriageAssistantAgent",
    "TriageAssistantInput",
    "TriageAssistantOutput",
    "ValidationAgent",
    "ValidationAgentInput",
    "ValidationAgentOutput",
]
