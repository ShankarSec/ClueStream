"""Handlers for case management endpoints."""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Tuple

from ..models import (
    CaseCreateRequest,
    CaseResponse,
    CaseUpdateRequest,
    ErrorResponse,
)

LOG = logging.getLogger(__name__)

__all__ = [
    "handle_create_case",
    "handle_get_case",
    "handle_list_cases",
    "handle_update_case",
]


def handle_create_case(
    body: Dict[str, Any],
    storage: Any,
) -> Tuple[Dict[str, Any], int]:
    """POST /api/v1/cases - Create a new investigation case."""
    try:
        req = CaseCreateRequest.from_dict(body)
    except Exception as exc:  # pragma: no cover - defensive
        return ErrorResponse(f"Invalid request body: {exc}", 400).to_dict(), 400

    try:
        if storage is None:
            return ErrorResponse("Storage not available", 503).to_dict(), 503
        case_id = storage.create_case({
            "title": req.title,
            "description": req.description,
            "status": "open",
            "severity": req.severity,
        })
        case = storage.get_case(case_id)
        if not case:
            return ErrorResponse("Case created but not found", 500).to_dict(), 500
        return CaseResponse(**case).to_dict(), 201
    except Exception as exc:  # pragma: no cover - defensive
        LOG.exception("Failed to create case")
        return ErrorResponse(f"Failed to create case: {exc}", 500).to_dict(), 500


def handle_get_case(
    case_id: str,
    storage: Any,
) -> Tuple[Dict[str, Any], int]:
    """GET /api/v1/cases/{id} - Retrieve a case by ID."""
    try:
        if storage is None:
            return ErrorResponse("Storage not available", 503).to_dict(), 503
        case = storage.get_case(case_id)
        if not case:
            return ErrorResponse("Case not found", 404).to_dict(), 404
        return CaseResponse(**case).to_dict(), 200
    except Exception as exc:  # pragma: no cover - defensive
        LOG.exception("Failed to retrieve case")
        return ErrorResponse(f"Failed to retrieve case: {exc}", 500).to_dict(), 500


def handle_list_cases(
    query_params: Dict[str, List[str]],
    storage: Any,
) -> Tuple[Dict[str, Any], int]:
    """GET /api/v1/cases - List cases with optional filtering."""
    try:
        limit = int(query_params.get("limit", ["100"])[0])
        offset = int(query_params.get("offset", ["0"])[0])
    except (ValueError, TypeError):
        return ErrorResponse("Invalid pagination parameters", 400).to_dict(), 400

    status = query_params.get("status", [None])[0]

    try:
        if storage is None:
            return ErrorResponse("Storage not available", 503).to_dict(), 503
        cases = storage.list_cases(limit=limit, offset=offset, status=status)
        return {
            "cases": [CaseResponse(**c).to_dict() for c in cases],
            "count": len(cases),
            "offset": offset,
            "limit": limit,
        }, 200
    except Exception as exc:  # pragma: no cover - defensive
        LOG.exception("Failed to list cases")
        return ErrorResponse(f"Failed to list cases: {exc}", 500).to_dict(), 500


def handle_update_case(
    case_id: str,
    body: Dict[str, Any],
    storage: Any,
) -> Tuple[Dict[str, Any], int]:
    """PATCH /api/v1/cases/{id} - Update a case."""
    try:
        req = CaseUpdateRequest.from_dict(body)
    except Exception as exc:  # pragma: no cover - defensive
        return ErrorResponse(f"Invalid request body: {exc}", 400).to_dict(), 400

    try:
        if storage is None:
            return ErrorResponse("Storage not available", 503).to_dict(), 503
        # Build update dict from non-None fields
        updates: Dict[str, Any] = {}
        if req.title is not None:
            updates["title"] = req.title
        if req.description is not None:
            updates["description"] = req.description
        if req.status is not None:
            updates["status"] = req.status
        if req.severity is not None:
            updates["severity"] = req.severity

        if not updates:
            return ErrorResponse("No fields to update", 400).to_dict(), 400

        success = storage.update_case(case_id, updates)
        if not success:
            return ErrorResponse("Case not found", 404).to_dict(), 404

        case = storage.get_case(case_id)
        if not case:
            return ErrorResponse("Case updated but not found", 500).to_dict(), 500
        return CaseResponse(**case).to_dict(), 200
    except Exception as exc:  # pragma: no cover - defensive
        LOG.exception("Failed to update case")
        return ErrorResponse(f"Failed to update case: {exc}", 500).to_dict(), 500
