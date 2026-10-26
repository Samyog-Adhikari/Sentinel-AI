"""Unit tests for the in-memory session store."""

from __future__ import annotations

import pytest

from sentinel_ai.models import Project, Task, TaskType
from sentinel_ai.session import InMemoryCollection, SessionStore


@pytest.mark.asyncio
async def test_in_memory_collection_crud() -> None:
    coll = InMemoryCollection()
    assert await coll.count() == 0

    proj = Project(program_id="prog-1", name="Target Alpha")
    await coll.put(proj.id, proj)

    assert await coll.count() == 1
    retrieved = await coll.get(proj.id)
    assert retrieved == proj

    all_records = await coll.list_all()
    assert len(all_records) == 1

    deleted = await coll.delete(proj.id)
    assert deleted is True
    assert await coll.count() == 0

    assert await coll.delete("non-existent") is False


@pytest.mark.asyncio
async def test_session_store_audit_sequence() -> None:
    store = SessionStore()
    seq1 = await store.next_audit_sequence()
    seq2 = await store.next_audit_sequence()
    seq3 = await store.next_audit_sequence()
    assert seq1 == 1
    assert seq2 == 2
    assert seq3 == 3


@pytest.mark.asyncio
async def test_session_store_clear() -> None:
    store = SessionStore()
    task = Task(type=TaskType.ANALYZE, inputs={"target": "bundle.js"})
    await store.tasks.put(task.id, task)
    assert await store.tasks.count() == 1

    await store.clear()
    assert await store.tasks.count() == 0
    assert await store.next_audit_sequence() == 1
