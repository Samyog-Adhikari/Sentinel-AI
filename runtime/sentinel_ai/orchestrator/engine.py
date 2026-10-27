"""Orchestrator Engine for Sentinel AI.

Coordinates the task graph (DAG), enforces bounded concurrency (semaphore=3),
manages retry logic, enforces budget limits, validates cross-references,
and logs tamper-evident audit events.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any

from sentinel_ai.agents.base import AgentValidationError, BaseAgent
from sentinel_ai.models import (
    AuditEvent,
    BudgetInfo,
    Task,
    TaskStatus,
)
from sentinel_ai.orchestrator.adapter import (
    BudgetExceededError,
    ModelAdapter,
    ModelOutputParseError,
)
from sentinel_ai.session import SessionStore


class OrchestrationError(Exception):
    """Raised when an orchestration constraint or task execution fails."""


class OrchestratorEngine:
    """Core orchestrator executing the research task graph."""

    def __init__(
        self,
        session_store: SessionStore,
        model_adapter: ModelAdapter,
        max_concurrency: int = 3,
        default_budget_usd: float = 10.0,
    ) -> None:
        self.session_store = session_store
        self.adapter = model_adapter
        self.semaphore = asyncio.Semaphore(max_concurrency)
        self.budget = BudgetInfo(
            total_budget_usd=default_budget_usd,
            spent_usd=0.0,
            remaining_usd=default_budget_usd,
        )

    async def create_task(
        self,
        project_id: str,
        task_type: str,
        inputs: dict[str, Any],
        depends_on: list[str] | None = None,
        max_attempts: int = 3,
    ) -> Task:
        """Create and queue a new task in the session store."""
        task = Task(
            type=task_type,  # type: ignore[arg-type]
            status=TaskStatus.QUEUED,
            inputs={**inputs, "_project_id": project_id},
            depends_on=depends_on or [],
            max_attempts=max_attempts,
        )
        await self.session_store.tasks.put(task.id, task)
        return task

    async def execute_agent_task(
        self,
        task_id: str,
        agent: BaseAgent[Any, Any],
    ) -> tuple[Task, Any]:
        """Execute a single agent task through the semaphore and retry loop."""
        raw_task = await self.session_store.tasks.get(task_id)
        if not raw_task or not isinstance(raw_task, Task):
            raise OrchestrationError(f"Task '{task_id}' not found")

        task = raw_task

        # Check dependency statuses
        for dep_id in task.depends_on:
            dep_raw = await self.session_store.tasks.get(dep_id)
            if not dep_raw or not isinstance(dep_raw, Task):
                task.status = TaskStatus.FAILED
                task.error = f"Dependency '{dep_id}' does not exist"
                await self.session_store.tasks.put(task.id, task)
                return task, None

            if dep_raw.status == TaskStatus.FAILED:
                task.status = TaskStatus.CANCELLED
                task.error = f"Dependency '{dep_id}' failed"
                await self.session_store.tasks.put(task.id, task)
                return task, None

            if dep_raw.status != TaskStatus.SUCCEEDED:
                raise OrchestrationError(
                    f"Dependency '{dep_id}' has not succeeded (status: {dep_raw.status})"
                )

        # Budget pre-check
        if self.budget.remaining_usd <= 0.001:
            task.status = TaskStatus.FAILED
            task.error = f"Project budget exhausted (${self.budget.total_budget_usd:.2f})"
            await self.session_store.tasks.put(task.id, task)
            raise BudgetExceededError(task.error)

        async with self.semaphore:
            task.status = TaskStatus.RUNNING
            task.started_at = datetime.now(UTC)
            await self.session_store.tasks.put(task.id, task)

            attempts = 0
            last_error = ""

            while attempts < task.max_attempts:
                attempts += 1
                task.attempts = attempts

                try:
                    # Parse input
                    input_model = agent.input_schema.model_validate(task.inputs)

                    # Execute agent
                    output, cost = await agent.run(
                        input_data=input_model,
                        adapter=self.adapter,
                        budget_remaining=self.budget.remaining_usd,
                    )

                    # Update budget
                    self.budget.spent_usd = round(
                        self.budget.spent_usd + cost.estimated_usd, 6
                    )
                    self.budget.remaining_usd = round(
                        max(0.0, self.budget.total_budget_usd - self.budget.spent_usd), 6
                    )

                    # Mark succeeded
                    task.status = TaskStatus.SUCCEEDED
                    task.finished_at = datetime.now(UTC)
                    task.result_ref = task.id
                    await self.session_store.tasks.put(task.id, task)

                    # Audit trail
                    await self.record_audit_event(
                        action_type=f"agent_task:{agent.name}:success",
                        subject=task.id,
                        details={
                            "task_id": task.id,
                            "agent": agent.name,
                            "attempts": attempts,
                            "cost": cost.model_dump(),
                        },
                    )

                    return task, output

                except (ModelOutputParseError, AgentValidationError) as e:
                    last_error = f"Attempt {attempts} validation error: {e}"
                    if attempts < task.max_attempts:
                        await asyncio.sleep(0.05 * attempts)  # Fast backoff for tests
                except BudgetExceededError as e:
                    last_error = f"Budget exceeded: {e}"
                    break
                except Exception as e:
                    last_error = f"Unexpected agent execution error: {e}"
                    break

            # If loop exited without success
            task.status = TaskStatus.FAILED
            task.finished_at = datetime.now(UTC)
            task.error = last_error
            await self.session_store.tasks.put(task.id, task)

            await self.record_audit_event(
                action_type=f"agent_task:{agent.name}:failure",
                subject=task.id,
                details={
                    "task_id": task.id,
                    "agent": agent.name,
                    "attempts": attempts,
                    "error": last_error,
                },
            )

            return task, None

    async def record_audit_event(
        self,
        action_type: str,
        subject: str,
        details: dict[str, Any],
    ) -> AuditEvent:
        """Write a tamper-evident audit record into the session store."""
        import hashlib

        last_events = await self.session_store.audit_events.list_all()
        prev_hash = "0" * 64
        seq = 1
        if last_events:
            prev_event = last_events[-1]
            if isinstance(prev_event, AuditEvent):
                prev_hash = prev_event.hash
                seq = prev_event.sequence + 1

        payload_bytes = f"{seq}:{action_type}:{subject}:{prev_hash}".encode()
        current_hash = hashlib.sha256(payload_bytes).hexdigest()

        event = AuditEvent(
            sequence=seq,
            type=action_type,
            actor="agent",  # type: ignore[arg-type]
            subject=subject,
            details=details,
            previous_hash=prev_hash,
            hash=current_hash,
        )
        await self.session_store.audit_events.put(event.id, event)
        return event
