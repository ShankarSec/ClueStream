"""Authentication middleware for ClueStream REST API.

Validates Bearer tokens against the dashboard session store. Offline mode
does not import or use this module.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, Optional

__all__ = [
    "require_auth",
    "extract_bearer_token",
    "validate_session",
]


def extract_bearer_token(headers: Dict[str, str]) -> Optional[str]:
    """Extract a Bearer token from the Authorization header.

    Returns the token string, or None if missing/invalid.
    """
    auth = headers.get("Authorization", "") or headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return auth[7:].strip() or None


def validate_session(
    token: Optional[str],
    sessions: Any,
) -> Optional[Dict[str, Any]]:
    """Validate a session token against the session store.

    Returns the session dict if valid, or None if invalid/missing.
    """
    if not token or sessions is None:
        return None
    try:
        session = sessions.get(token)
    except Exception:
        return None
    if not session:
        return None
    return session


def require_auth(
    handler: Callable,
    sessions: Any,
) -> Callable:
    """Decorator factory: require a valid session for an API handler.

    Usage inside the Handler class::

        def do_GET(self):
            return require_auth(self._handle_alerts, self.sessions)()

    Returns the handler result, or an (ErrorResponse, status_code) tuple
    when authentication fails.
    """
    def wrapper(*args, **kwargs):
        # The handler is a bound method of the HTTP handler instance.
        # We need to extract the request headers from self.
        http_handler = args[0] if args else None
        if http_handler is None:
            return ErrorResponse("Internal server error", 500), 500
        token = extract_bearer_token(http_handler.headers)
        session = validate_session(token, sessions)
        if not session:
            return ErrorResponse("Authentication required", 401), 401
        # Attach the session to the handler for downstream use
        http_handler._api_session = session  # type: ignore[attr-defined]
        return handler(*args, **kwargs)
    return wrapper


# Avoid importing models at module load to keep this file importable
# without the full API stack.
try:  # pragma: no cover - models import for type hints only
    from ..models import ErrorResponse
except Exception:  # pragma: no cover
    ErrorResponse = None  # type: ignore[assignment]
