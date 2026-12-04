"""Handler for GET /api/v1/status — collector lifecycle and storage stats."""
from __future__ import annotations

from typing import Any, Dict, Tuple

__all__ = ["handle_status"]


def handle_status(manager: Any = None, storage: Any = None) -> Tuple[Dict[str, Any], int]:
    """Return operational status without exposing tokens or event contents."""
    status: Dict[str, Any] = {
        "status": "ok",
        "streaming": {"running": False, "sources": []},
        "storage": {},
    }
    if storage is not None:
        try:
            status["storage"] = storage.stats()
        except Exception:  # pragma: no cover - defensive
            status["storage"] = {}
    if manager is not None:
        try:
            stats = manager.stats()
            # Drop raw source detail that is not useful over the API.
            stats.pop("detector", None)
            status["streaming"] = stats
        except Exception:  # pragma: no cover - defensive
            pass
    return status, 200
