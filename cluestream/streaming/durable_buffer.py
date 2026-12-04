"""Bounded in-memory queue with a private disk-backed overflow (Phase 6).

Implements the same small interface as :class:`cluestream.streaming.buffer.EventBuffer`
so it can be injected into ``StreamingManager`` without changing the pipeline.
The SQLite spool uses the same hardened, 0600/0700 storage as offline analysis
and is deleted on ``close()``.
"""
from __future__ import annotations

import logging
import threading
from collections import deque
from typing import Any, Deque, Dict, List, Optional

from ..event_store import EventStore, SpoolError, new_spool_path

LOG = logging.getLogger(__name__)

__all__ = ["DurableEventBuffer"]


class DurableEventBuffer:
    """FIFO buffer that spills older events to disk instead of dropping them."""

    def __init__(
        self,
        max_size: int = 10_000,
        spill_threshold_events: int = 5_000,
        max_spool_mb: int = 256,
        spool_dir: Optional[str] = None,
    ):
        if max_size < 1 or spill_threshold_events < 1:
            raise ValueError("max_size and spill_threshold_events must be >= 1")
        self.max_size = int(max_size)
        self.spill_threshold = min(int(spill_threshold_events), self.max_size)
        self.max_spool_mb = max(0, int(max_spool_mb))
        self.spool_dir = spool_dir
        self._memory: Deque[Dict[str, Any]] = deque()
        self._store: Optional[EventStore] = None
        self._next_seq = 1
        self._dropped = 0
        self._lock = threading.RLock()

    def _spill_locked(self) -> None:
        store = EventStore(
            new_spool_path(self.spool_dir),
            max_mb=self.max_spool_mb,
        )
        try:
            for item in self._memory:
                store.append(item)
            store.flush()
        except BaseException:
            store.close()
            raise
        self._store = store
        self._memory.clear()

    def put(self, event: Dict[str, Any]) -> None:
        with self._lock:
            if self._store is None and len(self._memory) >= self.spill_threshold:
                self._spill_locked()
            if self._store is not None:
                self._store.append(event)
                return
            if len(self._memory) >= self.max_size:
                self._dropped += 1
                self._memory.popleft()
            self._memory.append(event)

    def get(self, block: bool = False, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """Return one oldest event. Non-blocking (``block`` is accepted for API parity)."""
        with self._lock:
            if self._store is not None:
                try:
                    event = self._store.get_by_seq(self._next_seq)
                except SpoolError:
                    event = None
                if event is not None:
                    self._next_seq += 1
                    self._store.delete_up_to(self._next_seq - 1)
                    self._next_seq = 1
                    return event
            if self._memory:
                return self._memory.popleft()
            return None

    def drain(self, max_events: Optional[int] = None) -> List[Dict[str, Any]]:
        with self._lock:
            limit = self.size() if max_events is None else max(1, int(max_events))
            out: List[Dict[str, Any]] = []
            if self._store is not None:
                while len(out) < limit:
                    try:
                        event = self._store.get_by_seq(self._next_seq)
                    except SpoolError:
                        break
                    out.append(event)
                    self._next_seq += 1
                if self._next_seq > 1:
                    self._store.delete_up_to(self._next_seq - 1)
                    self._next_seq = 1
            while len(out) < limit and self._memory:
                out.append(self._memory.popleft())
            return out

    def size(self) -> int:
        with self._lock:
            spilled = self._store.remaining() if self._store is not None else 0
            return len(self._memory) + spilled

    def dropped(self) -> int:
        with self._lock:
            return self._dropped

    def stats(self) -> Dict[str, int]:
        with self._lock:
            spilled = self._store.remaining() if self._store is not None else 0
            return {
                "size": len(self._memory) + spilled,
                "max_size": self.max_size,
                "memory": len(self._memory),
                "on_disk": spilled,
                "spilled": self._store is not None,
                "dropped": self._dropped,
            }

    def close(self) -> None:
        with self._lock:
            if self._store is not None:
                self._store.close()
                self._store = None
            self._memory.clear()
