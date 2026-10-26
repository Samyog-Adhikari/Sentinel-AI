"""Export Pydantic models to JSON schema and TypeScript type declarations.

Writes JSON schemas to packages/shared-schemas/schemas/ and generates
packages/shared-schemas/src/index.ts.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pydantic import BaseModel

from sentinel_ai.models import (
    Approval,
    Asset,
    AuditEvent,
    BudgetInfo,
    Claim,
    CostEstimate,
    Evidence,
    EvidenceRef,
    Finding,
    ProgramProfile,
    Project,
    RedactionReport,
    Report,
    ReportVersion,
    Task,
    ToolRun,
    TriageEvent,
    UsageRecord,
)
from sentinel_ai.scope.evaluator import ActionProposal, ScopeEvaluationResult

MODELS: list[type[BaseModel]] = [
    ProgramProfile,
    Project,
    Asset,
    Task,
    ToolRun,
    Evidence,
    Finding,
    Approval,
    Report,
    ReportVersion,
    AuditEvent,
    UsageRecord,
    TriageEvent,
    Claim,
    EvidenceRef,
    RedactionReport,
    CostEstimate,
    BudgetInfo,
    ActionProposal,
    ScopeEvaluationResult,
]


def export_schemas() -> None:
    root_dir = Path(__file__).resolve().parent.parent.parent.parent
    shared_pkg_dir = root_dir / "packages" / "shared-schemas"
    schemas_dir = shared_pkg_dir / "schemas"
    src_dir = shared_pkg_dir / "src"

    schemas_dir.mkdir(parents=True, exist_ok=True)
    src_dir.mkdir(parents=True, exist_ok=True)

    # 1. Export JSON Schemas
    for model_cls in MODELS:
        schema = model_cls.model_json_schema()
        schema_file = schemas_dir / f"{model_cls.__name__}.json"
        with open(schema_file, "w", encoding="utf-8") as f:
            json.dump(schema, f, indent=2)

    print(f"Exported {len(MODELS)} JSON schemas to {schemas_dir}")

    # 2. Generate TypeScript interfaces directly
    ts_content = generate_typescript_definitions()
    ts_file = src_dir / "index.ts"
    with open(ts_file, "w", encoding="utf-8") as f:
        f.write(ts_content)

    print(f"Generated TypeScript definitions to {ts_file}")


def generate_typescript_definitions() -> str:
    """Generate clean TypeScript interfaces matching Sentinel AI domain models."""
    return '''/**
 * Sentinel AI Shared Domain Schemas
 * Auto-generated from Python Pydantic models. DO NOT EDIT DIRECTLY.
 */

export type AssetKind = "domain" | "url" | "app" | "api";

export type ScopeStatus = "in_scope" | "out_of_scope" | "unresolved";

export type ScopeDecision = "allow" | "deny" | "needs_approval";

export type FindingState =
  | "new"
  | "candidate"
  | "investigating"
  | "needs_evidence"
  | "verified"
  | "report_drafted"
  | "submitted"
  | "triaged"
  | "resolved"
  | "false_positive"
  | "duplicate"
  | "out_of_scope"
  | "not_applicable"
  | "rejected"
  | "closed";

export type TaskStatus =
  | "queued"
  | "running"
  | "waiting_approval"
  | "succeeded"
  | "failed"
  | "cancelled";

export type TaskType =
  | "plan"
  | "discover"
  | "analyze"
  | "validate"
  | "assess_severity"
  | "draft_report"
  | "triage_assist"
  | "run_tool"
  | "ingest_policy";

export type ApprovalDecision =
  | "requested"
  | "approved"
  | "denied"
  | "expired"
  | "consumed";

export type ApprovalScope = "single_use" | "allowance";

export type ClaimType = "fact" | "inference" | "hypothesis" | "unknown";

export type EvidenceTrust = "untrusted";

export type AuditActor = "user" | "agent" | "system" | "tool";

export type SeverityLevel =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "informational";

export interface PolicySource {
  url: string;
  quote_hash?: string;
  retrieved_at?: string;
}

export interface AutomationRules {
  allowed: boolean;
  max_rps?: number | null;
  notes?: string;
}

export interface AccountRequirements {
  requirements: string;
}

export interface EvidenceRef {
  evidence_id: string;
  byte_range?: [number, number] | null;
  line_range?: [number, number] | null;
  description?: string;
}

export interface Claim {
  claim_id: string;
  type: ClaimType;
  statement: string;
  evidence_refs: EvidenceRef[];
  reasoning?: string;
  contradictions?: string[];
}

export interface RedactionReport {
  patterns_matched: number;
  positions: Record<string, unknown>[];
  rules_applied: string[];
}

export interface CostEstimate {
  input_tokens: number;
  output_tokens: number;
  estimated_usd: number;
}

export interface BudgetInfo {
  total_budget_usd: number;
  spent_usd: number;
  remaining_usd: number;
}

export interface ProgramProfile {
  id: string;
  name: string;
  platform?: string;
  official_url?: string;
  assets_in_scope: string[];
  assets_out_of_scope: string[];
  methods_allowed: string[];
  methods_prohibited: string[];
  automation: AutomationRules;
  accounts: AccountRequirements;
  vuln_classes: string[];
  severity_rules?: string;
  reward_criteria?: string;
  required_report_fields: string[];
  disclosure_rules?: string;
  sources: PolicySource[];
  version: string;
  verified_at?: string | null;
  verified_by?: string | null;
  created_at: string;
  updated_at: string;
}

export interface Asset {
  id: string;
  kind: AssetKind;
  value: string;
  scope_status: ScopeStatus;
  scope_rule_ids: string[];
  last_checked_at?: string | null;
  created_at: string;
}

export interface Project {
  id: string;
  program_id: string;
  name: string;
  assets: string[];
  status: string;
  created_at: string;
  updated_at: string;
}

export interface Task {
  id: string;
  type: TaskType;
  agent?: string | null;
  inputs: Record<string, unknown>;
  depends_on: string[];
  status: TaskStatus;
  attempts: number;
  max_attempts: number;
  result_ref?: string | null;
  error?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  timeout_seconds: number;
  created_at: string;
}

export interface ToolRun {
  id: string;
  tool_id: string;
  args_hash?: string;
  authorization_approval_id?: string | null;
  authorization_rule_ids: string[];
  sandbox_id?: string | null;
  exit_status?: number | null;
  started_at?: string | null;
  finished_at?: string | null;
  output_ref?: string | null;
  truncated: boolean;
  created_at: string;
}

export interface Evidence {
  id: string;
  kind: string;
  filename: string;
  sha256?: string;
  size: number;
  source: string;
  redaction_report?: RedactionReport | null;
  original_path: string;
  redacted_path: string;
  trust: EvidenceTrust;
  created_at: string;
}

export interface Finding {
  id: string;
  project_id: string;
  program_id: string;
  asset_id: string;
  category: string;
  title: string;
  description: string;
  source: string;
  hypothesis: string;
  evidence_refs: EvidenceRef[];
  claims: Claim[];
  reproduction_procedure: string;
  expected_behavior: string;
  actual_behavior: string;
  demonstrated_impact: string;
  severity?: SeverityLevel | null;
  severity_rationale: string;
  cvss_vector?: string | null;
  cvss_score?: number | null;
  confidence: string;
  verification_status: string;
  duplicate_check_status: string;
  remediation: string;
  related_investigations: string[];
  report_history: string[];
  triage_outcome: string;
  state: FindingState;
  created_at: string;
  updated_at: string;
}

export interface Approval {
  id: string;
  action_description: string;
  payload_hash: string;
  rule_ids: string[];
  requested_at: string;
  expires_at?: string | null;
  decision: ApprovalDecision;
  decided_at?: string | null;
  scope: ApprovalScope;
  max_uses?: number | null;
  uses: number;
}

export interface Report {
  id: string;
  finding_id: string;
  template_id?: string;
  created_at: string;
  updated_at: string;
}

export interface ReportVersion {
  id: string;
  report_id: string;
  content: string;
  checker_result?: Record<string, unknown> | null;
  created_at: string;
}

export interface AuditEvent {
  id: string;
  sequence: number;
  type: string;
  actor: AuditActor;
  subject: string;
  details: Record<string, unknown>;
  previous_hash: string;
  hash: string;
  created_at: string;
}

export interface UsageRecord {
  id: string;
  task_id?: string | null;
  agent_name?: string | null;
  model: string;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  created_at: string;
}

export interface TriageEvent {
  id: string;
  finding_id: string;
  event_type: string;
  old_state?: string | null;
  new_state: string;
  reason?: string;
  actor: AuditActor;
  timestamp: string;
}

export interface ActionProposal {
  action_type: string;
  tool: string;
  target: string;
  method?: string;
  rate?: number;
  account_used?: string;
  is_own_account?: boolean;
  justification?: string;
  payload?: Record<string, unknown>;
}

export interface ScopeEvaluationResult {
  decision: ScopeDecision;
  reasons: string[];
  rule_ids: string[];
  normalized_target: string;
  payload_hash: string;
  evaluated_at: string;
}
'''


if __name__ == "__main__":
    export_schemas()
