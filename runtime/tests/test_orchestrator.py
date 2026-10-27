"""Integration test suite for Orchestrator Engine and Tasks/Approvals API (Phase 5)."""

from __future__ import annotations

import httpx
import pytest

from sentinel_ai.agents import ScopeAgent
from sentinel_ai.app import create_app
from sentinel_ai.fixtures.meta_profile import get_meta_program_profile
from sentinel_ai.models import Approval, ApprovalScope, TaskStatus
from sentinel_ai.orchestrator import (
    BudgetExceededError,
    MockModelAdapter,
    OrchestratorEngine,
)
from sentinel_ai.session import SessionStore


@pytest.mark.asyncio
async def test_orchestrator_task_lifecycle_and_audit() -> None:
    session_store = SessionStore()
    adapter = MockModelAdapter()
    engine = OrchestratorEngine(session_store=session_store, model_adapter=adapter)

    profile = get_meta_program_profile()
    await session_store.programs.put(profile.id, profile)

    adapter.set_response(
        "ScopeAgentOutput",
        {
            "interpretation": "Domain is in scope",
            "structured_rules": [
                {
                    "target_pattern": "*.instagram.com",
                    "method": None,
                    "decision": "allow",
                    "source_quote": "*.instagram.com",
                    "source_url": "",
                    "confidence": "high",
                    "confidence_rationale": "Direct match",
                }
            ],
            "ambiguities": [],
            "recommendation": "Allow",
        },
    )

    task = await engine.create_task(
        project_id="proj-01",
        task_type="ingest_policy",
        inputs={
            "program_profile": profile.model_dump(),
            "query": "Is instagram in scope?",
        },
    )
    assert task.status == TaskStatus.QUEUED

    agent = ScopeAgent()
    finished_task, output = await engine.execute_agent_task(task.id, agent)

    assert finished_task.status == TaskStatus.SUCCEEDED
    assert finished_task.attempts == 1
    assert output is not None

    # Verify audit event logged with hash
    events = await session_store.audit_events.list_all()
    assert len(events) == 1
    assert events[0].subject == task.id
    assert len(events[0].hash) == 64


@pytest.mark.asyncio
async def test_orchestrator_dependency_failure_cancels_task() -> None:
    session_store = SessionStore()
    adapter = MockModelAdapter()
    engine = OrchestratorEngine(session_store=session_store, model_adapter=adapter)

    dep_task = await engine.create_task(
        project_id="proj-01",
        task_type="discover",
        inputs={},
    )
    # Force dep task to failed
    dep_task.status = TaskStatus.FAILED
    await session_store.tasks.put(dep_task.id, dep_task)

    child_task = await engine.create_task(
        project_id="proj-01",
        task_type="validate",
        inputs={},
        depends_on=[dep_task.id],
    )

    agent = ScopeAgent()
    finished_child, _ = await engine.execute_agent_task(child_task.id, agent)

    assert finished_child.status == TaskStatus.CANCELLED
    assert "failed" in finished_child.error


@pytest.mark.asyncio
async def test_orchestrator_budget_exhaustion() -> None:
    session_store = SessionStore()
    adapter = MockModelAdapter()
    # Tiny budget of 1 cent
    engine = OrchestratorEngine(
        session_store=session_store,
        model_adapter=adapter,
        default_budget_usd=0.0001,
    )

    task = await engine.create_task(
        project_id="proj-01",
        task_type="plan",
        inputs={},
    )

    agent = ScopeAgent()
    with pytest.raises(BudgetExceededError):
        await engine.execute_agent_task(task.id, agent)


@pytest.mark.asyncio
async def test_tasks_and_approvals_api_endpoints() -> None:
    session_token = "valid-test-token"
    csrf_token = "csrf-token-123"

    app = create_app(session_token=session_token, csrf_token=csrf_token)

    headers = {
        "Authorization": f"Bearer {session_token}",
        "X-CSRF-Token": csrf_token,
        "Host": "127.0.0.1",
    }

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
        # 1. Create task
        res_create = await client.post(
            "/v1/projects/proj-test-01/tasks",
            headers=headers,
            json={
                "task_type": "analyze",
                "inputs": {"test": "data"},
                "depends_on": [],
            },
        )
        assert res_create.status_code == 200
        task_data = res_create.json()
        task_id = task_data["id"]
        assert task_data["status"] == "queued"

        # 2. List tasks
        res_list = await client.get("/v1/projects/proj-test-01/tasks", headers=headers)
        assert res_list.status_code == 200
        tasks = res_list.json()
        assert len(tasks) == 1
        assert tasks[0]["id"] == task_id

        # 3. Get task
        res_get = await client.get(f"/v1/tasks/{task_id}", headers=headers)
        assert res_get.status_code == 200
        assert res_get.json()["id"] == task_id

        # 4. Cancel task
        res_cancel = await client.post(f"/v1/tasks/{task_id}/cancel", headers=headers)
        assert res_cancel.status_code == 200
        assert res_cancel.json()["status"] == "cancelled"

        # 5. Approvals: create approval in session store
        session_store = app.state.session_store
        appr = Approval(
            action_description="Execute nuclei against target",
            payload_hash="sha256-test-hash",
            rule_ids=["RULE-09-CONSEQUENTIAL"],
            scope=ApprovalScope.SINGLE_USE,
        )
        await session_store.approvals.put(appr.id, appr)

        # 6. List approvals
        res_appr_list = await client.get("/v1/approvals", headers=headers)
        assert res_appr_list.status_code == 200
        assert len(res_appr_list.json()) == 1

        # 7. Decide approval (approve)
        res_decide = await client.post(
            f"/v1/approvals/{appr.id}/decide",
            headers=headers,
            json={"decision": "approved", "notes": "Researcher confirmed test account"},
        )
        assert res_decide.status_code == 200
        assert res_decide.json()["decision"] == "approved"
        assert res_decide.json()["decided_at"] is not None
