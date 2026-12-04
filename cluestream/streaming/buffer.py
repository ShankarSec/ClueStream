"""Thread-safe event buffer for streaming ingestion (Phase 4).

Provides a bounded, thread-safe FIFO buffer for events arriving from
multiple ingestion sources (file watcher, syslog, HTTP collector).
Designed for single-process, multi-threaded HTTP server usage.
"""
from __future__ import annotations

import threading
from collections import deque
from typing import Any, Deque, Dict, List, Optional

__all__ = [
    "EventBuffer",
]


class EventBuffer:
    """Thread-safe bounded buffer for streaming events.

    Uses a deque with maxlen for automatic backpressure (oldest events
    are dropped when the buffer is full). All operations are protected
    by a single lock with a condition variable for blocking reads.
    """

    def __init__(self, max_size: int = 10_000):
        if max_size < 1:
            raise ValueError("max_size must be >= 1")
        self.max_size = max_size
        self._buffer: "Deque[Dict[str, Any]]" = deque(maxlen=max_size)
        self._lock = threading.Lock()
        self._not_empty = threading.Condition(self._lock)
        self._dropped = 0

    def put(self, event: Dict[str, Any]) -> None:
        """Add an event to the buffer. Non-blocking.

        If the buffer is full, the oldest event is silently dropped
        and the dropped counter is incremented.
        """
        with self._lock:
            if len(self._buffer) >= self.max_size:
                self._dropped += 1
                # deque with maxlen auto-drops oldest on append
            self._buffer.append(event)
            self._not_empty.notify()

    def get(
        self,
        block: bool = True,
        timeout: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        """Remove and return an event from the buffer.

        Args:
            block: If True, block until an event is available.
            timeout: Maximum seconds to wait when blocking.

        Returns:
            The next event dict, or None if the buffer is empty and
            (not block or timeout expired).
        """
        with self._not_empty:
            while not self._buffer:
                if not block:
                    return None
                if not self._not_empty.wait(timeout):
                    return None
            return self._buffer.popleft()

    def drain(self, max_events: Optional[int] = None) -> List[Dict[str, Any]]:
        """Remove and return up to max_events events from the buffer.

        Args:
            max_events: Maximum number of events to drain. If None,
                drains all available events.

        Returns:
            List of event dicts (may be empty).
        """
        with self._lock:
            if max_events is None:
                events = list(self._buffer)
                self._buffer.clear()
            else:
                events = []
                for _ in range(min(max_events, len(self._buffer))):
                    events.append(self._buffer.popleft())
            return events

    def size(self) -> int:
        """Return the current number of events in the buffer."""
        with self._lock:
            return len(self._buffer)

    def dropped(self) -> int:
        """Return the number of events dropped due to buffer full."""
        with self._lock:
            return self._dropped

    def stats(self) -> Dict[str, int]:
        """Return buffer statistics."""
        with self._lock:
            return {
                "size": len(self._buffer),
                "max_size": self.max_size,
                "dropped": self._dropped,
            }
