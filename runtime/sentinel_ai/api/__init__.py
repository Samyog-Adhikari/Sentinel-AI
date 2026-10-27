"""Sentinel AI REST and SSE API Router.

Implements all endpoints defined in TRD Section 6.
In Phase 2, functional endpoints return structured 501 Not Implemented stubs
while the SSE event stream provides live project update transport.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, Field
from sse_starlette.sse import EventSourceResponse

from sentinel_ai.models import (
    Approval,
    ApprovalDecision,
    ProgramProfile,
    Task,
    TaskStatus,
)
from sentinel_ai.scope.evaluator import ActionProposal

if TYPE_CHECKING:
    from sentinel_ai.events import ProjectEventBus

router = APIRouter()


def not_implemented(endpoint: str) -> Any:
    """Raise standard 501 Not Implemented with clear endpoint identifier."""
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail=f"Endpoint '{endpoint}' is not yet implemented in Phase 2 milestone",
    )


# ---------------------------------------------------------------------------
# Server-Sent Events (Live Updates)
# ---------------------------------------------------------------------------

@router.get("/projects/{project_id}/events")
async def stream_project_events(project_id: str, request: Request) -> EventSourceResponse:
    """Server-Sent Events endpoint streaming live project updates to the client."""
    event_bus: ProjectEventBus = request.app.state.event_bus
    return EventSourceResponse(event_bus.subscribe(project_id))


# ---------------------------------------------------------------------------
# Session Endpoints
# ---------------------------------------------------------------------------

@router.get("/session")
async def get_session() -> Any:
    return not_implemented("get_session")


@router.post("/session/export")
async def export_session() -> Any:
    return not_implemented("export_session")


@router.post("/session/import")
async def import_session() -> Any:
    return not_implemented("import_session")


@router.delete("/session")
async def delete_session() -> Any:
    return not_implemented("delete_session")


# ---------------------------------------------------------------------------
# Program Profiles
# ---------------------------------------------------------------------------

@router.get("/programs")
async def list_programs(request: Request) -> list[dict[str, Any]]:
    """List all program profiles. Initializes default Meta fixture if store is empty."""
    session_store = request.app.state.session_store
    count = await session_store.programs.count()
    if count == 0:
        from sentinel_ai.fixtures.meta_profile import get_meta_program_profile

        meta_profile = get_meta_program_profile()
        await session_store.programs.put(meta_profile.id, meta_profile)

    programs = await session_store.programs.list_all()
    return [p.model_dump() for p in programs if isinstance(p, ProgramProfile)]


@router.post("/programs")
async def create_program(profile: ProgramProfile, request: Request) -> dict[str, Any]:
    """Create a new program profile in the session store."""
    session_store = request.app.state.session_store
    await session_store.programs.put(profile.id, profile)
    return profile.model_dump()


@router.get("/programs/{program_id}")
async def get_program(program_id: str, request: Request) -> dict[str, Any]:
    """Retrieve a specific program profile by identifier."""
    session_store = request.app.state.session_store
    prog = await session_store.programs.get(program_id)
    if not prog or not isinstance(prog, ProgramProfile):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Program profile '{program_id}' not found",
        )
    return cast("dict[str, Any]", prog.model_dump())


@router.post("/programs/{program_id}/policy/refresh")
async def refresh_program_policy(program_id: str) -> Any:
    return not_implemented(f"refresh_program_policy:{program_id}")


@router.post("/programs/{program_id}/policy/confirm")
async def confirm_program_policy(program_id: str) -> Any:
    return not_implemented(f"confirm_program_policy:{program_id}")


# ---------------------------------------------------------------------------
# Research Projects & Assets
# ---------------------------------------------------------------------------

@router.get("/projects")
async def list_projects() -> Any:
    return not_implemented("list_projects")


@router.post("/projects")
async def create_project() -> Any:
    return not_implemented("create_project")


@router.get("/projects/{project_id}")
async def get_project(project_id: str) -> Any:
    return not_implemented(f"get_project:{project_id}")


@router.post("/projects/{project_id}/assets")
async def add_project_asset(project_id: str) -> Any:
    return not_implemented(f"add_project_asset:{project_id}")


@router.get("/projects/{project_id}/assets")
async def list_project_assets(project_id: str) -> Any:
    return not_implemented(f"list_project_assets:{project_id}")


# ---------------------------------------------------------------------------
# Deterministic Scope Engine
# ---------------------------------------------------------------------------

@router.post("/scope/evaluate")
async def evaluate_scope_endpoint(proposal: ActionProposal, request: Request) -> dict[str, Any]:
    """Evaluate an action proposal deterministically against program scope rules."""
    from sentinel_ai.scope.evaluator import evaluate_scope

    session_store = request.app.state.session_store

    # Find the target program profile (or load default Meta profile)
    program_id = request.headers.get("x-program-id", "prog-meta-whitehat")
    profile = await session_store.programs.get(program_id)
    if not profile:
        from sentinel_ai.fixtures.meta_profile import get_meta_program_profile

        profile = get_meta_program_profile()
        await session_store.programs.put(profile.id, profile)

    # Evaluate scope deterministically
    result = evaluate_scope(proposal=proposal, profile=profile)
    return result.model_dump()


# ---------------------------------------------------------------------------
# Orchestrated Tasks
# ---------------------------------------------------------------------------

class CreateTaskRequest(BaseModel):
    """Payload to create and schedule an orchestrated task."""
    task_type: str
    inputs: dict[str, Any] = Field(default_factory=dict)
    depends_on: list[str] = Field(default_factory=list)


@router.get("/projects/{project_id}/tasks")
async def list_project_tasks(project_id: str, request: Request) -> list[dict[str, Any]]:
    """List all orchestrated tasks for a given research project."""
    session_store = request.app.state.session_store
    all_tasks = await session_store.tasks.list_all()
    return [
        t.model_dump()
        for t in all_tasks
        if isinstance(t, Task)
        and t.inputs.get("_project_id") == project_id
    ]


@router.post("/projects/{project_id}/tasks")
async def create_project_task(
    project_id: str,
    body: CreateTaskRequest,
    request: Request,
) -> dict[str, Any]:
    """Queue a new orchestrated task in the project DAG."""
    orchestrator = request.app.state.orchestrator
    task = await orchestrator.create_task(
        project_id=project_id,
        task_type=body.task_type,
        inputs=body.inputs,
        depends_on=body.depends_on,
    )
    return cast("dict[str, Any]", task.model_dump())


@router.get("/tasks/{task_id}")
async def get_task(task_id: str, request: Request) -> dict[str, Any]:
    """Retrieve details and execution status of a task."""
    session_store = request.app.state.session_store
    task = await session_store.tasks.get(task_id)
    if not task or not isinstance(task, Task):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Task '{task_id}' not found",
        )
    return cast("dict[str, Any]", task.model_dump())


@router.post("/tasks/{task_id}/cancel")
async def cancel_task(task_id: str, request: Request) -> dict[str, Any]:
    """Cancel a queued or running task."""
    session_store = request.app.state.session_store
    task = await session_store.tasks.get(task_id)
    if not task or not isinstance(task, Task):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Task '{task_id}' not found",
        )
    task.status = TaskStatus.CANCELLED
    await session_store.tasks.put(task.id, task)
    return cast("dict[str, Any]", task.model_dump())


# ---------------------------------------------------------------------------
# Research Assistant Chat
# ---------------------------------------------------------------------------

@router.post("/projects/{project_id}/chat")
async def assistant_chat(project_id: str) -> Any:
    return not_implemented(f"assistant_chat:{project_id}")


# ---------------------------------------------------------------------------
# Evidence Vault
# ---------------------------------------------------------------------------

@router.get("/projects/{project_id}/evidence")
async def list_project_evidence(project_id: str) -> Any:
    return not_implemented(f"list_project_evidence:{project_id}")


@router.post("/projects/{project_id}/evidence")
async def upload_evidence(project_id: str) -> Any:
    return not_implemented(f"upload_evidence:{project_id}")


@router.get("/evidence/{evidence_id}")
async def get_evidence(evidence_id: str) -> Any:
    return not_implemented(f"get_evidence:{evidence_id}")


@router.get("/evidence/{evidence_id}/redaction-preview")
async def get_redaction_preview(evidence_id: str) -> Any:
    return not_implemented(f"get_redaction_preview:{evidence_id}")


# ---------------------------------------------------------------------------
# Findings & Verification Lifecycle
# ---------------------------------------------------------------------------

@router.get("/findings")
async def list_findings() -> Any:
    return not_implemented("list_findings")


@router.get("/projects/{project_id}/findings")
async def list_project_findings(project_id: str) -> Any:
    return not_implemented(f"list_project_findings:{project_id}")


@router.post("/projects/{project_id}/findings")
async def create_finding(project_id: str) -> Any:
    return not_implemented(f"create_finding:{project_id}")


@router.get("/findings/{finding_id}")
async def get_finding(finding_id: str) -> Any:
    return not_implemented(f"get_finding:{finding_id}")


@router.patch("/findings/{finding_id}")
async def patch_finding(finding_id: str) -> Any:
    return not_implemented(f"patch_finding:{finding_id}")


@router.post("/findings/{finding_id}/transition")
async def transition_finding_state(finding_id: str) -> Any:
    return not_implemented(f"transition_finding_state:{finding_id}")


# ---------------------------------------------------------------------------
# Human Approvals
# ---------------------------------------------------------------------------

class DecideApprovalRequest(BaseModel):
    """Payload to approve or deny an action proposal requiring human sign-off."""
    decision: ApprovalDecision
    notes: str = ""


@router.get("/approvals")
async def list_approvals(request: Request) -> list[dict[str, Any]]:
    """List all pending or completed human approvals."""
    session_store = request.app.state.session_store
    all_approvals = await session_store.approvals.list_all()
    return [
        a.model_dump()
        for a in all_approvals
        if isinstance(a, Approval)
    ]


@router.get("/projects/{project_id}/approvals")
async def list_project_approvals(project_id: str, request: Request) -> list[dict[str, Any]]:
    """List approvals for a specific project."""
    session_store = request.app.state.session_store
    all_approvals = await session_store.approvals.list_all()
    return [
        a.model_dump()
        for a in all_approvals
        if isinstance(a, Approval)
    ]


@router.post("/approvals/{approval_id}/decide")
async def decide_approval(
    approval_id: str,
    body: DecideApprovalRequest,
    request: Request,
) -> dict[str, Any]:
    """Record human approval or denial for a consequential action."""
    session_store = request.app.state.session_store
    approval = await session_store.approvals.get(approval_id)
    if not approval or not isinstance(approval, Approval):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request '{approval_id}' not found",
        )
    approval.decision = body.decision
    approval.decided_at = datetime.now(UTC)
    await session_store.approvals.put(approval.id, approval)
    return cast("dict[str, Any]", approval.model_dump())


# ---------------------------------------------------------------------------
# Reports & Quality Checker
# ---------------------------------------------------------------------------

@router.get("/projects/{project_id}/reports")
async def list_project_reports(project_id: str) -> Any:
    return not_implemented(f"list_project_reports:{project_id}")


@router.post("/findings/{finding_id}/reports")
async def create_finding_report(finding_id: str) -> Any:
    return not_implemented(f"create_finding_report:{finding_id}")


@router.post("/reports/{report_id}/check")
async def check_report(report_id: str) -> Any:
    return not_implemented(f"check_report:{report_id}")


@router.get("/reports/{report_id}/export")
async def export_report(report_id: str) -> Any:
    return not_implemented(f"export_report:{report_id}")


# ---------------------------------------------------------------------------
# Tool Integrations & Usage
# ---------------------------------------------------------------------------

@router.get("/integrations")
async def list_integrations() -> Any:
    return not_implemented("list_integrations")


@router.post("/integrations/{integration_id}/test")
async def test_integration(integration_id: str) -> Any:
    return not_implemented(f"test_integration:{integration_id}")


@router.get("/usage")
async def get_usage() -> Any:
    return not_implemented("get_usage")
