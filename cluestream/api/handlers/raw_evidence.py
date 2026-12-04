"""Handlers for the Phase 5 expiring raw-evidence vault."""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Tuple

from ..models import ErrorResponse
from ._persist import current_retention

LOG = logging.getLogger(__name__)

__all__ = [
    "handle_list_raw_evidence",
    "handle_get_raw_evidence",
    "handle_retention",
    "handle_purge",
]


def handle_list_raw_evidence(
    query_params: Dict[str, List[str]],
    storage: Any,
) -> Tuple[Dict[str, Any], int]:
    """List sealed raw-evidence metadata (never the sealed payload)."""
    if storage is None:
        return ErrorResponse("Storage not available", 503).to_dict(), 503
    try:
        limit = int(query_params.get("limit", ["100"])[0])
    except (ValueError, TypeError, IndexError):
        return ErrorResponse("Invalid limit", 400).to_dict(), 400
    limit = max(1, min(limit, 1000))
    alert_id = query_params.get("alert_id", [None])[0]
    try:
        evidence = storage.list_raw_evidence(alert_id=alert_id, limit=limit)
    except NotImplementedError:
        return ErrorResponse("Raw evidence vault not supported by backend", 503).to_dict(), 503
    except Exception:  # pragma: no cover - defensive
        LOG.exception("Failed to list raw evidence")
        return ErrorResponse("Failed to list raw evidence", 500).to_dict(), 500
    return {"evidence": evidence, "count": len(evidence), "limit": limit}, 200


def handle_get_raw_evidence(
    evidence_id: str,
    storage: Any,
) -> Tuple[Dict[str, Any], int]:
    """Verify and decrypt one raw-evidence record for investigation."""
    policy = current_retention()
    if not policy.enabled:
        return ErrorResponse("Raw evidence vault is not enabled", 503).to_dict(), 503
    if storage is None:
        return ErrorResponse("Storage not available", 503).to_dict(), 503
    try:
        record = storage.get_raw_evidence(evidence_id, policy.vault_key)
    except ValueError:
        # Do not leak integrity details to an unauthenticated response body.
        return ErrorResponse("Raw evidence integrity check failed", 500).to_dict(), 500
    except NotImplementedError:
        return ErrorResponse("Raw evidence vault not supported by backend", 503).to_dict(), 503
    except Exception:  # pragma: no cover - defensive
        LOG.exception("Failed to read raw evidence")
        return ErrorResponse("Failed to read raw evidence", 500).to_dict(), 500
    if record is None:
        return ErrorResponse("Raw evidence not found", 404).to_dict(), 404
    return record, 200


def handle_retention(storage: Any = None) -> Tuple[Dict[str, Any], int]:
    """Return the active retention policy (never includes the vault key)."""
    policy = current_retention()
    return {
        "status": "ok",
        "normal_events_hours": 0,
        "alert_evidence_hours": policy.alert_evidence_hours,
        "max_events_per_alert": policy.max_events_per_alert,
        "vault_enabled": policy.enabled,
    }, 200


def handle_purge(storage: Any) -> Tuple[Dict[str, Any], int]:
    """Delete expired raw evidence (Admin-only route in the server)."""
    if storage is None:
        return ErrorResponse("Storage not available", 503).to_dict(), 503
    try:
        purged = storage.purge_expired_raw_evidence()
        audit = storage.retention_audit(limit=10)
    except NotImplementedError:
        return ErrorResponse("Retention not supported by backend", 503).to_dict(), 503
    except Exception:  # pragma: no cover - defensive
        LOG.exception("Retention purge failed")
        return ErrorResponse("Retention purge failed", 500).to_dict(), 500
    return {"purged": purged, "audit": audit}, 200
