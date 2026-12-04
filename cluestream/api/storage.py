"""Storage backend for ClueStream REST API (Phase 5).

Wraps the persistent SQLite storage backend via ``StorageManager``.
Provides the same interface used by API handlers. All data is persisted
to SQLite and survives process restarts.

This replaces the Phase 3 in-memory placeholder with a durable backend.
"""
from __future__ import annotations

import tempfile
from typing import Any, Dict, List, Optional

from ..storage.manager import StorageManager

__all__ = [
    "InMemoryStorage",
]


class InMemoryStorage:
    """Wrapper around the persistent SQLite storage backend.

    Despite the name (kept for backward compatibility with Phase 3 code),
    this class delegates all operations to a ``StorageManager`` backed by
    SQLite. Data is persisted to disk and survives process restarts.
    """

    def __init__(self, db_path: Optional[str] = None) -> None:
        self._manager = StorageManager(
            backend_type="sqlite",
            db_path=db_path or tempfile.mktemp(suffix=".db"),
        )

    # ── Alerts ────────────────────────────────────────────────────────

    def store_alert(self, alert: Dict[str, Any]) -> str:
        return self._manager.store_alert(alert)

    def get_alerts(
        self,
        limit: int = 100,
        offset: int = 0,
        severity: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        return self._manager.get_alerts(
            limit=limit, offset=offset, severity=severity
        )

    # ── IOCs ──────────────────────────────────────────────────────────

    def store_ioc(self, ioc: Dict[str, Any]) -> str:
        return self._manager.store_ioc(ioc)

    def get_iocs(
        self,
        type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        return self._manager.get_iocs(type=type)

    # ── Cases ─────────────────────────────────────────────────────────

    def create_case(self, case: Dict[str, Any]) -> str:
        return self._manager.create_case(case)

    def get_case(self, case_id: str) -> Optional[Dict[str, Any]]:
        return self._manager.get_case(case_id)

    def list_cases(
        self,
        limit: int = 100,
        offset: int = 0,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        return self._manager.list_cases(
            limit=limit, offset=offset, status=status
        )

    def update_case(
        self,
        case_id: str,
        updates: Dict[str, Any],
    ) -> bool:
        return self._manager.update_case(case_id, updates)

    # ── Evidence ──────────────────────────────────────────────────────

    def store_evidence(
        self,
        case_id: str,
        evidence: Dict[str, Any],
    ) -> str:
        return self._manager.store_evidence(case_id, evidence)

    def list_evidence(
        self,
        case_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        return self._manager.list_evidence(case_id=case_id)

    # ── Raw evidence vault (Phase 5) ──────────────────────────────────

    def store_raw_evidence(self, alert_id: str, payload: Dict[str, Any],
                           ttl_hours: int = 72,
                           vault_key: Optional[bytes] = None) -> str:
        return self._manager.store_raw_evidence(
            alert_id, payload, ttl_hours=ttl_hours, vault_key=vault_key
        )

    def get_raw_evidence(self, evidence_id: str,
                         vault_key: Optional[bytes] = None) -> Optional[Dict[str, Any]]:
        return self._manager.get_raw_evidence(evidence_id, vault_key=vault_key)

    def list_raw_evidence(self, alert_id: Optional[str] = None,
                          limit: int = 100) -> List[Dict[str, Any]]:
        return self._manager.list_raw_evidence(alert_id=alert_id, limit=limit)

    def purge_expired_raw_evidence(self, now_iso: Optional[str] = None) -> int:
        return self._manager.purge_expired_raw_evidence(now_iso=now_iso)

    def retention_audit(self, limit: int = 100) -> List[Dict[str, Any]]:
        return self._manager.retention_audit(limit=limit)

    # ── Stats ─────────────────────────────────────────────────────────

    def stats(self) -> Dict[str, int]:
        return self._manager.stats()

    def close(self) -> None:
        """Close the underlying storage backend."""
        self._manager.close()
