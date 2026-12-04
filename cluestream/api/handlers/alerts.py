"""Handler for GET /api/v1/alerts - Retrieve stored alerts."""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Tuple

from ..models import AlertResponse, ErrorResponse

LOG = logging.getLogger(__name__)

__all__ = [
    "handle_alerts",
]


def handle_alerts(
    query_params: Dict[str, List[str]],
    storage: Any,
) -> Tuple[Dict[str, Any], int]:
    """Retrieve alerts with optional filtering and pagination.

    Args:
        query_params: Parsed query string parameters (lists of values).
        storage: Storage backend instance with get_alerts() method.

    Returns:
        (response_dict, status_code) tuple.
    """
    try:
        limit = int(query_params.get("limit", ["100"])[0])
        offset = int(query_params.get("offset", ["0"])[0])
    except (ValueError, TypeError):
        return ErrorResponse("Invalid pagination parameters", 400).to_dict(), 400

    severity = query_params.get("severity", [None])[0]

    try:
        if storage is None:
            return ErrorResponse("Storage not available", 503).to_dict(), 503
        alerts = storage.get_alerts(limit=limit, offset=offset, severity=severity)
        return AlertResponse(
            alerts=alerts,
            count=len(alerts),
            offset=offset,
            limit=limit,
        ).to_dict(), 200
    except Exception as exc:  # pragma: no cover - defensive
        LOG.exception("Failed to retrieve alerts")
        return ErrorResponse(f"Failed to retrieve alerts: {exc}", 500).to_dict(), 500
