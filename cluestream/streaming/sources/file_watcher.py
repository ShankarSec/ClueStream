"""File watcher source for ClueStream streaming ingestion (Phase 4).

Polls a directory for new or modified log files and ingests them through
a callback. Uses polling (not inotify) to remain stdlib-only and
cross-platform.

Mode-gated: only operates in LIVE or HYBRID mode.
"""
from __future__ import annotations

import logging
import os
import threading
from typing import Callable, Optional

from ...mode import OperationMode, is_live

LOG = logging.getLogger(__name__)

__all__ = [
    "FileWatcher",
]


class FileWatcher:
    """Polls a directory for new or modified log files.

    On each poll cycle, lists the directory and checks modification times
    against a seen-files map. New or modified files are passed to the
    callback for ingestion.

    Does NOT use inotify — relies on polling to remain stdlib-only and
    work on all platforms including network filesystems.
    """

    def __init__(
        self,
        directory: str,
        callback: Callable[[str], None],
        poll_interval: float = 5.0,
        mode: OperationMode = OperationMode.OFFLINE,
        file_patterns: Optional[list] = None,
    ):
        if not is_live(mode):
            raise ValueError(
                f"FileWatcher requires LIVE or HYBRID mode, got {mode.value}"
            )
        self.directory = directory
        self.callback = callback
        self.poll_interval = max(0.5, poll_interval)
        self.mode = mode
        self.file_patterns = file_patterns or [
            ".log", ".txt", ".csv", ".json", ".jsonl", ".xml",
            ".evtx", ".pcap", ".pcapng", ".gz", ".zip",
        ]
        self.seen_files: dict = {}  # filename -> mtime
        self.running = False
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self.files_processed = 0
        self.errors = 0

    def start(self) -> None:
        """Start the file watcher polling thread."""
        if self.running:
            return
        if not os.path.isdir(self.directory):
            LOG.warning(
                "FileWatcher directory does not exist: %s", self.directory
            )
        self.running = True
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        LOG.info("FileWatcher started: %s (poll %.1fs)", self.directory, self.poll_interval)

    def stop(self) -> None:
        """Stop the file watcher and wait for the thread to exit."""
        self.running = False
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5.0)
        LOG.info("FileWatcher stopped: %d files processed, %d errors",
                 self.files_processed, self.errors)

    def _run(self) -> None:
        """Main polling loop."""
        while self.running and not self._stop_event.is_set():
            try:
                self._poll()
            except Exception:  # pragma: no cover - defensive
                LOG.exception("FileWatcher poll error")
                self.errors += 1
            self._stop_event.wait(self.poll_interval)

    def _poll(self) -> None:
        """Single poll cycle: check for new/modified files."""
        try:
            entries = os.listdir(self.directory)
        except OSError as exc:
            LOG.error("Cannot list directory %s: %s", self.directory, exc)
            self.errors += 1
            return

        for filename in entries:
            filepath = os.path.join(self.directory, filename)
            if not os.path.isfile(filepath):
                continue

            # Check extension filter
            _, ext = os.path.splitext(filename)
            if ext.lower() not in self.file_patterns:
                continue

            try:
                mtime = os.path.getmtime(filepath)
            except OSError:
                continue

            if filename not in self.seen_files or self.seen_files[filename] < mtime:
                self.seen_files[filename] = mtime
                LOG.info("FileWatcher: new/modified file %s", filename)
                try:
                    self.callback(filepath)
                    self.files_processed += 1
                except Exception as exc:  # pragma: no cover - defensive
                    LOG.error("Callback failed for %s: %s", filename, exc)
                    self.errors += 1

    def stats(self) -> dict:
        """Return watcher statistics."""
        return {
            "directory": self.directory,
            "running": self.running,
            "poll_interval": self.poll_interval,
            "files_seen": len(self.seen_files),
            "files_processed": self.files_processed,
            "errors": self.errors,
        }
