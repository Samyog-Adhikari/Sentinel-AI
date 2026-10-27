"""Core domain models for Sentinel AI.

All records use UUIDv7 identifiers, UTC timestamps, and strict Pydantic validation.
These models define the data contracts shared across every runtime module.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def new_id() -> str:
    """Generate a UUIDv7-style identifier (time-ordered)."""
    uuid7_fn = getattr(uuid, "uuid7", None)
    if callable(uuid7_fn):
        return str(uuid7_fn())
    return str(uuid.uuid4())


def utc_now() -> datetime:
    """Current UTC datetime."""
    return datetime.now(UTC)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class AssetKind(StrEnum):
    """Types of assets that can be in scope."""
    DOMAIN = "domain"
    URL = "url"
    APP = "app"
    API = "api"


class ScopeStatus(StrEnum):
    """Scope evaluation result for an asset."""
    IN_SCOPE = "in_scope"
    OUT_OF_SCOPE = "out_of_scope"
    UNRESOLVED = "unresolved"


class ScopeDecision(StrEnum):
    """Scope engine decision for a proposed action."""
    ALLOW = "allow"
    DENY = "deny"
    NEEDS_APPROVAL = "needs_approval"


class FindingState(StrEnum):
    """Finding lifecycle states."""
    NEW = "new"
    CANDIDATE = "candidate"
    INVESTIGATING = "investigating"
    NEEDS_EVIDENCE = "needs_evidence"
    VERIFIED = "verified"
    REPORT_DRAFTED = "report_drafted"
    SUBMITTED = "submitted"
    TRIAGED = "triaged"
    RESOLVED = "resolved"
    # Terminal / alternative states
    FALSE_POSITIVE = "false_positive"
    DUPLICATE = "duplicate"
    OUT_OF_SCOPE = "out_of_scope"
    NOT_APPLICABLE = "not_applicable"
    REJECTED = "rejected"
    CLOSED = "closed"


class TaskStatus(StrEnum):
    """Task lifecycle states."""
    QUEUED = "queued"
    RUNNING = "running"
    WAITING_APPROVAL = "waiting_approval"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class TaskType(StrEnum):
    """Types of orchestrated tasks."""
    PLAN = "plan"
    DISCOVER = "discover"
    ANALYZE = "analyze"
    VALIDATE = "validate"
    ASSESS_SEVERITY = "assess_severity"
    DRAFT_REPORT = "draft_report"
    TRIAGE_ASSIST = "triage_assist"
    RUN_TOOL = "run_tool"
    INGEST_POLICY = "ingest_policy"


class ApprovalDecision(StrEnum):
    """Approval states."""
    REQUESTED = "requested"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    CONSUMED = "consumed"


class ApprovalScope(StrEnum):
    """Whether an approval is single-use or a bounded allowance."""
    SINGLE_USE = "single_use"
    ALLOWANCE = "allowance"


class ClaimType(StrEnum):
    """Labels for claims that distinguish epistemic status."""
    FACT = "fact"
    INFERENCE = "inference"
    HYPOTHESIS = "hypothesis"
    UNKNOWN = "unknown"


class EvidenceTrust(StrEnum):
    """Trust level for evidence items. Always untrusted from tools/imports."""
    UNTRUSTED = "untrusted"


class AuditActor(StrEnum):
    """Who performed an audited action."""
    USER = "user"
    AGENT = "agent"
    SYSTEM = "system"
    TOOL = "tool"


class SeverityLevel(StrEnum):
    """Vulnerability severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


# ---------------------------------------------------------------------------
# Supporting models
# ---------------------------------------------------------------------------

class PolicySource(BaseModel):
    """A reference to an official source for a program rule."""
    url: str
    quote_hash: str = ""
    retrieved_at: datetime = Field(default_factory=utc_now)


class AutomationRules(BaseModel):
    """Automation restrictions for a program."""
    allowed: bool = True
    max_rps: float | None = None
    notes: str = ""


class AccountRequirements(BaseModel):
    """Account requirements for testing in a program."""
    requirements: str = ""


class EvidenceRef(BaseModel):
    """A pointer to a stored evidence record."""
    evidence_id: str
    byte_range: tuple[int, int] | None = None
    line_range: tuple[int, int] | None = None
    description: str = ""


class Claim(BaseModel):
    """A labeled statement with epistemic status and evidence citations."""
    claim_id: str = Field(default_factory=new_id)
    type: ClaimType
    statement: str
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    reasoning: str = ""
    contradictions: list[str] = Field(default_factory=list)


class RedactionReport(BaseModel):
    """Summary of redactions applied to an evidence file."""
    patterns_matched: int = 0
    positions: list[dict[str, Any]] = Field(default_factory=list)
    rules_applied: list[str] = Field(default_factory=list)


class CostEstimate(BaseModel):
    """Estimated cost for a task or plan."""
    input_tokens: int = 0
    output_tokens: int = 0
    estimated_usd: float = 0.0


class BudgetInfo(BaseModel):
    """Current budget state."""
    total_budget_usd: float = 10.0
    spent_usd: float = 0.0
    remaining_usd: float = 10.0


# ---------------------------------------------------------------------------
# Core domain models
# ---------------------------------------------------------------------------

class ProgramProfile(BaseModel):
    """A structured profile for a bug bounty program.

    Contains all rules, scope, and requirements needed by the scope engine
    and agents to operate within the program's boundaries.
    """
    id: str = Field(default_factory=new_id)
    name: str
    platform: str = ""
    official_url: str = ""
    assets_in_scope: list[str] = Field(default_factory=list)
    assets_out_of_scope: list[str] = Field(default_factory=list)
    methods_allowed: list[str] = Field(default_factory=list)
    methods_prohibited: list[str] = Field(default_factory=list)
    automation: AutomationRules = Field(default_factory=AutomationRules)
    accounts: AccountRequirements = Field(default_factory=AccountRequirements)
    vuln_classes: list[str] = Field(default_factory=list)
    severity_rules: str = ""
    reward_criteria: str = ""
    required_report_fields: list[str] = Field(default_factory=list)
    disclosure_rules: str = ""
    sources: list[PolicySource] = Field(default_factory=list)
    version: str = "1"
    verified_at: datetime | None = None
    verified_by: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class Asset(BaseModel):
    """An asset within a program's scope."""
    id: str = Field(default_factory=new_id)
    project_id: str = ""
    kind: AssetKind
    target: str
    scope_status: ScopeStatus = ScopeStatus.UNRESOLVED
    scope_rule_ids: list[str] = Field(default_factory=list)
    last_checked_at: datetime | None = None
    created_at: datetime = Field(default_factory=utc_now)


class Project(BaseModel):
    """A research project for a specific program."""
    id: str = Field(default_factory=new_id)
    program_id: str
    name: str
    assets: list[str] = Field(default_factory=list)  # asset IDs
    status: str = "active"
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class Task(BaseModel):
    """An orchestrated task in the research workflow."""
    id: str = Field(default_factory=new_id)
    type: TaskType
    agent: str | None = None
    inputs: dict[str, Any] = Field(default_factory=dict)
    depends_on: list[str] = Field(default_factory=list)
    status: TaskStatus = TaskStatus.QUEUED
    attempts: int = 0
    max_attempts: int = 3
    result_ref: str | None = None
    error: str | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    timeout_seconds: int = 120
    created_at: datetime = Field(default_factory=utc_now)


class ToolRun(BaseModel):
    """A record of a security tool execution."""
    id: str = Field(default_factory=new_id)
    tool_id: str
    args_hash: str = ""
    authorization_approval_id: str | None = None
    authorization_rule_ids: list[str] = Field(default_factory=list)
    sandbox_id: str | None = None
    exit_status: int | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    output_ref: str | None = None
    truncated: bool = False
    created_at: datetime = Field(default_factory=utc_now)


class Evidence(BaseModel):
    """An evidence item: imported artifact or tool output."""
    id: str = Field(default_factory=new_id)
    kind: str = ""  # har, http_raw, burp_xml, curl, text, image, tool_output
    filename: str = ""
    sha256: str = ""
    size: int = 0
    source: str = ""  # "upload" or tool_run id
    redaction_report: RedactionReport | None = None
    original_path: str = ""
    redacted_path: str = ""
    trust: EvidenceTrust = EvidenceTrust.UNTRUSTED
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("sha256")
    @classmethod
    def validate_sha256(cls, v: str) -> str:
        """Validate SHA-256 hash format if provided."""
        if v and len(v) != 64:
            msg = "SHA-256 hash must be 64 hex characters"
            raise ValueError(msg)
        return v.lower()


class Finding(BaseModel):
    """A security finding through its lifecycle."""
    id: str = Field(default_factory=new_id)
    project_id: str
    program_id: str
    asset_id: str
    category: str = ""  # CWE or vulnerability class
    title: str = ""
    description: str = ""
    source: str = ""  # discovery source
    hypothesis: str = ""
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    claims: list[Claim] = Field(default_factory=list)
    reproduction_procedure: str = ""
    expected_behavior: str = ""
    actual_behavior: str = ""
    demonstrated_impact: str = ""
    severity: SeverityLevel | None = None
    severity_rationale: str = ""
    cvss_vector: str | None = None
    cvss_score: float | None = None
    confidence: str = ""
    verification_status: str = ""
    duplicate_check_status: str = ""
    remediation: str = ""
    related_investigations: list[str] = Field(default_factory=list)
    report_history: list[str] = Field(default_factory=list)
    triage_outcome: str = ""
    state: FindingState = FindingState.NEW
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class Approval(BaseModel):
    """An approval request for a consequential action."""
    id: str = Field(default_factory=new_id)
    action_description: str
    payload_hash: str
    rule_ids: list[str] = Field(default_factory=list)
    requested_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime | None = None
    decision: ApprovalDecision = ApprovalDecision.REQUESTED
    decided_at: datetime | None = None
    scope: ApprovalScope = ApprovalScope.SINGLE_USE
    # For allowances
    max_uses: int | None = None
    uses: int = 0


class Report(BaseModel):
    """A vulnerability report."""
    id: str = Field(default_factory=new_id)
    finding_id: str
    template_id: str = ""
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class ReportVersion(BaseModel):
    """A version of a report's content."""
    id: str = Field(default_factory=new_id)
    report_id: str
    content: str = ""
    checker_result: dict[str, Any] | None = None
    created_at: datetime = Field(default_factory=utc_now)


class AuditEvent(BaseModel):
    """An immutable, hash-chained audit log entry."""
    id: str = Field(default_factory=new_id)
    sequence: int
    type: str
    actor: AuditActor
    subject: str = ""
    details: dict[str, Any] = Field(default_factory=dict)
    previous_hash: str = ""
    hash: str = ""
    created_at: datetime = Field(default_factory=utc_now)

    def compute_hash(self) -> str:
        """Compute the hash for this event based on its content and the previous hash."""
        content = f"{self.sequence}:{self.type}:{self.actor}:{self.subject}:{self.previous_hash}"
        return hashlib.sha256(content.encode()).hexdigest()


class UsageRecord(BaseModel):
    """A record of AI model or tool usage."""
    id: str = Field(default_factory=new_id)
    type: str = ""  # "model_call" or "tool_run"
    provider: str = ""
    model: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    task_id: str | None = None
    created_at: datetime = Field(default_factory=utc_now)


class TriageEvent(BaseModel):
    """A triage response from a bug bounty program."""
    id: str = Field(default_factory=new_id)
    finding_id: str
    message: str = ""
    classification: str = ""  # accepted, rejected, duplicate, needs_info, severity_changed, other
    response_notes: str = ""
    created_at: datetime = Field(default_factory=utc_now)


# ---------------------------------------------------------------------------
# Finding state machine transitions
# ---------------------------------------------------------------------------

# Valid transitions: from_state -> set of allowed to_states
FINDING_TRANSITIONS: dict[FindingState, set[FindingState]] = {
    FindingState.NEW: {
        FindingState.CANDIDATE,
        FindingState.FALSE_POSITIVE,
        FindingState.OUT_OF_SCOPE,
        FindingState.CLOSED,
    },
    FindingState.CANDIDATE: {
        FindingState.INVESTIGATING,
        FindingState.FALSE_POSITIVE,
        FindingState.DUPLICATE,
        FindingState.OUT_OF_SCOPE,
        FindingState.NOT_APPLICABLE,
        FindingState.CLOSED,
    },
    FindingState.INVESTIGATING: {
        FindingState.NEEDS_EVIDENCE,
        FindingState.VERIFIED,
        FindingState.FALSE_POSITIVE,
        FindingState.DUPLICATE,
        FindingState.OUT_OF_SCOPE,
        FindingState.NOT_APPLICABLE,
        FindingState.CLOSED,
    },
    FindingState.NEEDS_EVIDENCE: {
        FindingState.INVESTIGATING,
        FindingState.VERIFIED,
        FindingState.FALSE_POSITIVE,
        FindingState.DUPLICATE,
        FindingState.OUT_OF_SCOPE,
        FindingState.NOT_APPLICABLE,
        FindingState.CLOSED,
    },
    FindingState.VERIFIED: {
        FindingState.REPORT_DRAFTED,
        FindingState.FALSE_POSITIVE,
        FindingState.DUPLICATE,
        FindingState.CLOSED,
    },
    FindingState.REPORT_DRAFTED: {
        FindingState.SUBMITTED,
        FindingState.VERIFIED,  # back to edit
        FindingState.CLOSED,
    },
    FindingState.SUBMITTED: {
        FindingState.TRIAGED,
        FindingState.DUPLICATE,
        FindingState.REJECTED,
        FindingState.CLOSED,
    },
    FindingState.TRIAGED: {
        FindingState.RESOLVED,
        FindingState.REJECTED,
        FindingState.CLOSED,
    },
    FindingState.RESOLVED: set(),  # terminal
    FindingState.FALSE_POSITIVE: set(),
    FindingState.DUPLICATE: set(),
    FindingState.OUT_OF_SCOPE: set(),
    FindingState.NOT_APPLICABLE: set(),
    FindingState.REJECTED: set(),
    FindingState.CLOSED: set(),
}


def validate_finding_transition(
    current_state: FindingState,
    target_state: FindingState,
    finding: Finding,
) -> tuple[bool, str]:
    """Validate whether a finding state transition is allowed.

    Returns (allowed, reason). Checks both the state machine and
    transition guards (e.g., evidence checklist for Verified).
    """
    allowed_targets = FINDING_TRANSITIONS.get(current_state, set())
    if target_state not in allowed_targets:
        return (
            False,
            f"Transition from {current_state.value} to {target_state.value} is not allowed",
        )

    # Guard: Candidate requires at least one evidence reference and one hypothesis claim
    if target_state == FindingState.CANDIDATE:
        if not finding.evidence_refs:
            return False, "Candidate requires at least one evidence reference"
        has_hypothesis = any(c.type == ClaimType.HYPOTHESIS for c in finding.claims)
        if not has_hypothesis:
            return False, "Candidate requires at least one labeled hypothesis"

    # Guard: Verified requires the evidence checklist
    if target_state == FindingState.VERIFIED:
        if not finding.reproduction_procedure:
            return False, "Verified requires reproduction steps"
        if not finding.expected_behavior:
            return False, "Verified requires expected behavior"
        if not finding.actual_behavior:
            return False, "Verified requires actual behavior"
        if not finding.demonstrated_impact:
            return False, "Verified requires demonstrated impact"
        if not finding.evidence_refs:
            return False, "Verified requires evidence references"

    # Guard: Report Drafted requires Verified
    if target_state == FindingState.REPORT_DRAFTED and current_state != FindingState.VERIFIED:
        return False, "Report Drafted requires the finding to be Verified first"

    # Guard: Submitted can only be set by the researcher (checked at the API level)

    return True, "Transition allowed"
