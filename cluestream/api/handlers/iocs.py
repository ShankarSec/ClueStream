"""Handler for GET /api/v1/iocs - Retrieve extracted indicators of compromise."""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Tuple

from ..models import IOCResponse, ErrorResponse

LOG = logging.getLogger(__name__)

__all__ = [
    "handle_iocs",
]


def handle_iocs(
    query_params: Dict[str, List[str]],
    storage: Any,
) -> Tuple[Dict[str, Any], int]:
    """Retrieve IOCs with optional type filtering.

    Args:
        query_params: Parsed query string parameters (lists of values).
        storage: Storage backend instance with get_iocs() method.

    Returns:
        (response_dict, status_code) tuple.
    """
    ioc_type = query_params.get("type", [None])[0]

    try:
        if storage is None:
            return ErrorResponse("Storage not available", 503).to_dict(), 503
        iocs = storage.get_iocs(type=ioc_type)
        return IOCResponse(
            iocs=iocs,
            count=len(iocs),
        ).to_dict(), 200
    except Exception as exc:  # pragma: no cover - defensive
        LOG.exception("Failed to retrieve IOCs")
        return ErrorResponse(f"Failed to retrieve IOCs: {exc}", 500).to_dict(), 500
