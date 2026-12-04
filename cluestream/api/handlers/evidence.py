"""Handlers for evidence management endpoints."""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Tuple

from ..models import ErrorResponse

LOG = logging.getLogger(__name__)

__all__ = [
    "handle_store_evidence",
    "handle_list_evidence",
]


def handle_store_evidence(
    body: Dict[str, Any],
    storage: Any,
) -> Tuple[Dict[str, Any], int]:
    """POST /api/v1/evidence - Store evidence linked to a case."""
    case_id = str(body.get("case_id", ""))
    filename = str(body.get("filename", ""))
    sha256 = str(body.get("sha256", ""))
    description = str(body.get("description", ""))

    if not case_id or not filename or not sha256:
        return ErrorResponse(
            "case_id, filename, and sha256 are required", 400
        ).to_dict(), 400

    try:
        if storage is None:
            return ErrorResponse("Storage not available", 503).to_dict(), 503
        evidence_id = storage.store_evidence(case_id, {
            "filename": filename,
            "sha256": sha256,
            "description": description,
        })
        return {
            "id": evidence_id,
            "case_id": case_id,
            "filename": filename,
            "sha256": sha256,
            "status": "stored",
        }, 201
    except Exception as exc:  # pragma: no cover - defensive
        LOG.exception("Failed to store evidence")
        return ErrorResponse(f"Failed to store evidence: {exc}", 500).to_dict(), 500


def handle_list_evidence(
    query_params: Dict[str, List[str]],
    storage: Any,
) -> Tuple[Dict[str, Any], int]:
    """GET /api/v1/evidence - List evidence, optionally filtered by case."""
    case_id = query_params.get("case_id", [None])[0]

    try:
        if storage is None:
            return ErrorResponse("Storage not available", 503).to_dict(), 503
        evidence = storage.list_evidence(case_id=case_id)
        return {
            "evidence": evidence,
            "count": len(evidence),
        }, 200
    except Exception as exc:  # pragma: no cover - defensive
        LOG.exception("Failed to list evidence")
        return ErrorResponse(f"Failed to list evidence: {exc}", 500).to_dict(), 500
