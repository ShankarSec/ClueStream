"""Periodic retention purge for the live raw-evidence vault."""
from __future__ import annotations

import logging
import threading
from typing import Any, Dict

LOG = logging.getLogger(__name__)

__all__ = ["RetentionPurger"]


class RetentionPurger:
    """Delete expired sealed evidence on an interval; record each purge."""

    def __init__(self, storage: Any, interval_sec: float = 3600):
        self.storage = storage
        self.interval_sec = max(60.0, float(interval_sec))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_purged = 0
        self.running = False

    def purge_once(self) -> int:
        try:
            self.last_purged = int(self.storage.purge_expired_raw_evidence())
        except NotImplementedError:
            self.last_purged = 0
        except Exception:  # pragma: no cover - defensive
            LOG.exception("Retention purge failed")
            self.last_purged = 0
        return self.last_purged

    def _loop(self) -> None:
        while not self._stop.wait(self.interval_sec):
            self.purge_once()

    def start(self) -> None:
        if self.running:
            return
        self.running = True
        self._stop.clear()
        self.purge_once()
        self._thread = threading.Thread(
            target=self._loop, daemon=True, name="cluestream-retention"
        )
        self._thread.start()
        LOG.info("Retention purger started (interval %.0fs)", self.interval_sec)

    def stop(self) -> None:
        self.running = False
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5.0)
        self._thread = None
        LOG.info("Retention purger stopped (last purge removed %d)", self.last_purged)

    def stats(self) -> Dict[str, Any]:
        return {
            "running": self.running,
            "interval_sec": self.interval_sec,
            "last_purged": self.last_purged,
        }
