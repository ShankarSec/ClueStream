"""Rate-limiting middleware for ClueStream REST API.

Provides a sliding-window rate limiter keyed by client IP and endpoint.
"""
from __future__ import annotations

import threading
import time
from typing import Dict, List, Optional, Tuple

__all__ = [
    "APIRateLimiter",
    "is_rate_limited",
]


class APIRateLimiter:
    """Sliding-window rate limiter keyed by (client_ip, endpoint)."""

    def __init__(self, window_seconds: int = 60, max_requests: int = 100):
        self.window_seconds = window_seconds
        self.max_requests = max_requests
        self._requests: Dict[str, List[float]] = {}
        self._lock = threading.Lock()

    def is_allowed(self, key: str) -> Tuple[bool, int]:
        """Return (allowed, remaining_requests) for the given key."""
        now = time.time()
        with self._lock:
            window_start = now - self.window_seconds
            self._requests[key] = [
                t for t in self._requests.get(key, []) if t > window_start
            ]
            count = len(self._requests[key])
            remaining = max(0, self.max_requests - count)
            if count < self.max_requests:
                self._requests[key].append(now)
                return True, remaining - 1
            return False, 0

    def reset(self, key: str) -> None:
        """Reset rate limit for a key."""
        with self._lock:
            self._requests.pop(key, None)


# Global rate limiter instance (initialized by the API server)
_api_rate_limiter: Optional[APIRateLimiter] = None


def init_api_rate_limiter(
    window_seconds: int = 60,
    max_requests: int = 100,
) -> None:
    """Initialize the global API rate limiter."""
    global _api_rate_limiter
    _api_rate_limiter = APIRateLimiter(window_seconds, max_requests)


def get_api_rate_limiter() -> Optional[APIRateLimiter]:
    """Get the global API rate limiter."""
    return _api_rate_limiter


def is_rate_limited(
    client_ip: str,
    endpoint: str,
    limiter: Optional[APIRateLimiter] = None,
) -> Tuple[bool, int]:
    """Check whether a request is rate-limited.

    Returns (allowed, remaining). If no limiter is configured, always allows.
    """
    rl = limiter or get_api_rate_limiter()
    if rl is None:
        return True, 0
    return rl.is_allowed(f"{client_ip}:{endpoint}")
