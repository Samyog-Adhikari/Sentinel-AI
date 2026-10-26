"""In-memory event bus and Server-Sent Events (SSE) stream support."""

from __future__ import annotations

import asyncio
import json
import logging
from collections import defaultdict
from typing import TYPE_CHECKING, Any

from sse_starlette.event import ServerSentEvent

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator

logger = logging.getLogger(__name__)


class ProjectEventBus:
    """In-memory publish/subscribe event bus scoped by project_id."""

    def __init__(self) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[ServerSentEvent]]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def subscribe(self, project_id: str) -> AsyncGenerator[ServerSentEvent, None]:
        """Subscribe to events for a specific project. Yields ServerSentEvents."""
        queue: asyncio.Queue[ServerSentEvent] = asyncio.Queue(maxsize=100)
        async with self._lock:
            self._subscribers[project_id].add(queue)

        # Initial handshake event
        await queue.put(
            ServerSentEvent(
                event="connected",
                data=json.dumps({"project_id": project_id, "status": "active"}),
            )
        )

        try:
            while True:
                # Get next event from the queue
                event = await queue.get()
                yield event
        except asyncio.CancelledError:
            pass
        finally:
            async with self._lock:
                self._subscribers[project_id].discard(queue)
                if not self._subscribers[project_id]:
                    del self._subscribers[project_id]

    async def publish(
        self,
        project_id: str,
        event_type: str,
        data: dict[str, Any],
    ) -> int:
        """Publish an event to all active subscribers for the given project.

        Returns the number of subscribers that received the event.
        """
        event = ServerSentEvent(
            event=event_type,
            data=json.dumps(data),
        )

        async with self._lock:
            subscribers = list(self._subscribers.get(project_id, set()))

        count = 0
        for q in subscribers:
            try:
                q.put_nowait(event)
                count += 1
            except asyncio.QueueFull:
                logger.warning("Subscriber queue full for project %s; dropping event", project_id)

        return count
