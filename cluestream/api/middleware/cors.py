"""CORS middleware for ClueStream REST API.

Adds Cross-Origin Resource Sharing headers to API responses. Only origins
listed in configuration are allowed.
"""
from __future__ import annotations

from typing import Dict, List, Optional

__all__ = [
    "add_cors_headers",
    "is_origin_allowed",
]


def is_origin_allowed(
    origin: Optional[str],
    allowed_origins: List[str],
) -> bool:
    """Check whether an Origin header is allowed by CORS policy."""
    if not origin:
        return False
    return origin in allowed_origins or "*" in allowed_origins


def add_cors_headers(
    headers: Dict[str, str],
    origin: Optional[str] = None,
    allowed_origins: Optional[List[str]] = None,
) -> None:
    """Add CORS response headers to a headers dict (mutates in place).

    Only adds headers when the origin is explicitly allowed, preventing
    reflection of arbitrary attacker origins.
    """
    allowed = allowed_origins or []
    if not is_origin_allowed(origin, allowed):
        return
    headers["Access-Control-Allow-Origin"] = origin or "*"
    headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, X-CSRF-Token"
    headers["Access-Control-Allow-Credentials"] = "true"
    headers["Access-Control-Max-Age"] = "600"
