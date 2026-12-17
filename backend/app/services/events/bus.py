"""Thread-safe in-process SSE event bus bridging sync workers and async browser streams."""

import asyncio
from datetime import datetime, timezone
import itertools
import json
import threading
from typing import Any


class LiveEventBus:
    """Broadcasts real-time security triage events to connected SSE dashboard clients."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next_id = itertools.count(1)
        self._subscribers: dict[int, tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]] = {}

    def subscribe(self, loop: asyncio.AbstractEventLoop, maxsize: int = 100) -> tuple[int, asyncio.Queue[dict[str, Any]]]:
        sub_id = next(self._next_id)
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=maxsize)
        with self._lock:
            self._subscribers[sub_id] = (loop, queue)
        return sub_id, queue

    def unsubscribe(self, sub_id: int) -> None:
        with self._lock:
            self._subscribers.pop(sub_id, None)

    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def publish_event(self, event_type: str, data: dict[str, Any]) -> None:
        """Publish an event from any sync or async thread without blocking callers."""
        envelope = {
            "event": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": data,
        }
        with self._lock:
            targets = list(self._subscribers.items())

        for sub_id, (loop, queue) in targets:
            if loop.is_closed():
                self.unsubscribe(sub_id)
                continue
            try:
                loop.call_soon_threadsafe(self._enqueue_nonblocking, queue, envelope)
            except RuntimeError:
                self.unsubscribe(sub_id)

    @staticmethod
    def _enqueue_nonblocking(queue: asyncio.Queue[dict[str, Any]], payload: dict[str, Any]) -> None:
        if queue.full():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            queue.put_nowait(payload)
        except asyncio.QueueFull:
            pass


event_bus = LiveEventBus()


def format_sse_frame(event_name: str, payload: dict[str, Any]) -> str:
    """Format a valid Server-Sent Events frame."""
    return f"event: {event_name}\ndata: {json.dumps(payload, default=str)}\n\n"
