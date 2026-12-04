"""Optional wall-clock and address-space limits for an analysis run.

Both limits are disabled by default (``0``).  They are applied only on POSIX
and only in the main thread, so Windows and worker threads are unaffected.
"""

from __future__ import annotations

import signal
import threading

try:  # resource is POSIX-only; Windows continues with the no-op path
    import resource
except ImportError:  # pragma: no cover - platform dependent
    resource = None
from contextlib import contextmanager
from typing import Any, Dict, Iterator


@contextmanager
def runtime_limits(config: Dict[str, Any] | None) -> Iterator[None]:
    processing: Dict[str, Any] = (config or {}).get("processing") or {}
    seconds = int(processing.get("max_runtime_seconds") or 0)
    memory_mb = int(processing.get("max_memory_mb") or 0)

    old_handler = None
    old_alarm = None
    old_as_limit = None
    try:
        if seconds and hasattr(signal, "SIGALRM") and threading.current_thread() is threading.main_thread():
            def _on_alarm(signum, frame):  # pragma: no cover - signal path
                raise TimeoutError(f"analysis exceeded max_runtime_seconds={seconds}")

            old_handler = signal.signal(signal.SIGALRM, _on_alarm)
            old_alarm = signal.alarm(seconds)
        if memory_mb and hasattr(resource, "RLIMIT_AS"):
            old_as_limit = resource.getrlimit(resource.RLIMIT_AS)
            soft, hard = old_as_limit
            target = memory_mb * 1024 * 1024
            new_soft = min(target, hard) if hard != resource.RLIM_INFINITY else target
            resource.setrlimit(resource.RLIMIT_AS, (new_soft, hard))
        yield
    finally:
        if old_alarm is not None:
            signal.alarm(0)
        if old_handler is not None:
            signal.signal(signal.SIGALRM, old_handler)
        if old_as_limit is not None:
            resource.setrlimit(resource.RLIMIT_AS, old_as_limit)
