"""Handler for POST /api/v1/analyze - Analyze events through the detection pipeline."""
from __future__ import annotations

import logging
from typing import Any, Dict, Tuple

from ..models import AnalyzeRequest, AnalyzeResponse, ErrorResponse
from ._engine import run_detection
from ._persist import persist_results

LOG = logging.getLogger(__name__)

__all__ = [
    "handle_analyze",
]


def handle_analyze(
    body: Dict[str, Any],
    engine: Any,
    storage: Any = None,
) -> Tuple[Dict[str, Any], int]:
    """Analyze a batch of events and return detected alerts.

    Args:
        body: Parsed JSON request body.
        engine: Engine instance (from cluestream.engine.create_engine).

    Returns:
        (response_dict, status_code) tuple.
    """
    try:
        req = AnalyzeRequest.from_dict(body)
    except Exception as exc:  # pragma: no cover - defensive
        return ErrorResponse(f"Invalid request body: {exc}", 400).to_dict(), 400

    if not req.events:
        return ErrorResponse("No events provided", 400).to_dict(), 400

    try:
        detection_cfg = req.detection or {}
        alerts = run_detection(engine, req.events, detection=detection_cfg)
        counts = persist_results(req.events, alerts, storage)
        response = AnalyzeResponse(
            alerts=alerts,
            count=len(alerts),
            status="success",
        ).to_dict()
        response["persisted"] = storage is not None
        response["alerts_stored"] = counts["alerts_stored"]
        return response, 200
    except Exception as exc:  # pragma: no cover - defensive
        LOG.exception("Analysis failed")
        return ErrorResponse(f"Analysis failed: {exc}", 500).to_dict(), 500


# The analyze endpoint requires the engine to be initialized.
# In offline mode this endpoint is not exposed.
_REQUIRES_MODE = "live"
