"""In-memory session store with repository interface.

All state lives in memory for the MVP. The repository interface ensures
SQLite can replace this implementation later without changing callers.
"""

from __future__ import annotations

import asyncio
from typing import TypeVar

T = TypeVar("T")


class InMemoryCollection:
    """A thread-safe in-memory collection of Pydantic models keyed by id."""

    def __init__(self) -> None:
        self._data: dict[str, object] = {}
        self._lock = asyncio.Lock()

    async def get(self, record_id: str) -> object | None:
        async with self._lock:
            return self._data.get(record_id)

    async def list_all(self) -> list[object]:
        async with self._lock:
            return list(self._data.values())

    async def put(self, record_id: str, record: object) -> None:
        async with self._lock:
            self._data[record_id] = record

    async def delete(self, record_id: str) -> bool:
        async with self._lock:
            if record_id in self._data:
                del self._data[record_id]
                return True
            return False

    async def count(self) -> int:
        async with self._lock:
            return len(self._data)

    async def find(self, predicate: object) -> list[object]:
        """Find records matching a predicate function."""
        async with self._lock:
            return [r for r in self._data.values() if predicate(r)]  # type: ignore[operator]


class SessionStore:
    """In-memory session store holding all runtime state.

    Each collection is behind a repository interface so the implementation
    can be swapped to SQLite later without touching any callers.
    """

    def __init__(self) -> None:
        self.programs = InMemoryCollection()
        self.projects = InMemoryCollection()
        self.assets = InMemoryCollection()
        self.tasks = InMemoryCollection()
        self.tool_runs = InMemoryCollection()
        self.evidence = InMemoryCollection()
        self.findings = InMemoryCollection()
        self.approvals = InMemoryCollection()
        self.reports = InMemoryCollection()
        self.report_versions = InMemoryCollection()
        self.audit_events = InMemoryCollection()
        self.usage_records = InMemoryCollection()
        self.triage_events = InMemoryCollection()
        self._audit_sequence = 0
        self._audit_lock = asyncio.Lock()

    async def next_audit_sequence(self) -> int:
        """Get the next audit event sequence number."""
        async with self._audit_lock:
            self._audit_sequence += 1
            return self._audit_sequence

    async def clear(self) -> None:
        """Clear all session data."""
        self.programs = InMemoryCollection()
        self.projects = InMemoryCollection()
        self.assets = InMemoryCollection()
        self.tasks = InMemoryCollection()
        self.tool_runs = InMemoryCollection()
        self.evidence = InMemoryCollection()
        self.findings = InMemoryCollection()
        self.approvals = InMemoryCollection()
        self.reports = InMemoryCollection()
        self.report_versions = InMemoryCollection()
        self.audit_events = InMemoryCollection()
        self.usage_records = InMemoryCollection()
        self.triage_events = InMemoryCollection()
        self._audit_sequence = 0
