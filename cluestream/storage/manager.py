"""Storage manager for ClueStream live mode (Phase 5).

Selects and manages the storage backend (SQLite by default). Provides a
unified interface for the API layer while abstracting the underlying
database implementation.

Thread-safe: delegates thread safety to the backend.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from .backend import StorageBackend
from .sqlite_backend import SQLiteBackend

LOG = logging.getLogger(__name__)

__all__ = [
    "StorageManager",
]


class StorageManager:
    """Manages the storage backend for ClueStream.

    Created with a backend type and configuration. The backend is
    initialized on first use (lazy initialization) or explicitly via
    initialize().

    Offline mode: StorageManager is not instantiated in offline mode —
    the API server only starts in live/hybrid mode.
    """

    def __init__(
        self,
        backend_type: str = "sqlite",
        db_path: Optional[str] = None,
    ):
        self.backend_type = backend_type
        self.db_path = db_path or "./cluestream_live.db"
        self._backend: Optional[StorageBackend] = None
        self._initialized = False

    def initialize(self) -> None:
        """Initialize the storage backend. Idempotent."""
        if self._initialized:
            return

        if self.backend_type == "sqlite":
            self._backend = SQLiteBackend(self.db_path)
        else:
            raise ValueError(
                f"Unknown storage backend: {self.backend_type}. "
                f"Supported: sqlite"
            )

        self._backend.initialize()
        self._initialized = True
        LOG.info(
            "StorageManager initialized: backend=%s path=%s",
            self.backend_type, self.db_path,
        )

    def get_backend(self) -> StorageBackend:
        """Return the initialized backend, initializing if needed."""
        if not self._initialized:
            self.initialize()
        assert self._backend is not None
        return self._backend

    # ── Alerts ────────────────────────────────────────────────────────

    def store_alert(self, alert: Dict[str, Any]) -> str:
        return self.get_backend().store_alert(alert)

    def get_alerts(
        self,
        limit: int = 100,
        offset: int = 0,
        severity: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        return self.get_backend().get_alerts(
            limit=limit, offset=offset, severity=severity
        )

    # ── IOCs ──────────────────────────────────────────────────────────

    def store_ioc(self, ioc: Dict[str, Any]) -> str:
        return self.get_backend().store_ioc(ioc)

    def get_iocs(
        self,
        type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        return self.get_backend().get_iocs(type=type)

    # ── Cases ─────────────────────────────────────────────────────────

    def create_case(self, case: Dict[str, Any]) -> str:
        return self.get_backend().create_case(case)

    def get_case(self, case_id: str) -> Optional[Dict[str, Any]]:
        return self.get_backend().get_case(case_id)

    def list_cases(
        self,
        limit: int = 100,
        offset: int = 0,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        return self.get_backend().list_cases(
            limit=limit, offset=offset, status=status
        )

    def update_case(
        self,
        case_id: str,
        updates: Dict[str, Any],
    ) -> bool:
        return self.get_backend().update_case(case_id, updates)

    # ── Evidence ──────────────────────────────────────────────────────

    def store_evidence(
        self,
        case_id: str,
        evidence: Dict[str, Any],
    ) -> str:
        return self.get_backend().store_evidence(case_id, evidence)

    def list_evidence(
        self,
        case_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        return self.get_backend().list_evidence(case_id=case_id)

    # ── Raw evidence vault (Phase 5) ──────────────────────────────────

    def store_raw_evidence(self, alert_id: str, payload: Dict[str, Any],
                           ttl_hours: int = 72,
                           vault_key: Optional[bytes] = None) -> str:
        return self.get_backend().store_raw_evidence(
            alert_id, payload, ttl_hours=ttl_hours, vault_key=vault_key
        )

    def get_raw_evidence(self, evidence_id: str,
                         vault_key: Optional[bytes] = None) -> Optional[Dict[str, Any]]:
        return self.get_backend().get_raw_evidence(evidence_id, vault_key=vault_key)

    def list_raw_evidence(self, alert_id: Optional[str] = None,
                          limit: int = 100) -> List[Dict[str, Any]]:
        return self.get_backend().list_raw_evidence(alert_id=alert_id, limit=limit)

    def purge_expired_raw_evidence(self, now_iso: Optional[str] = None) -> int:
        return self.get_backend().purge_expired_raw_evidence(now_iso=now_iso)

    def retention_audit(self, limit: int = 100) -> List[Dict[str, Any]]:
        return self.get_backend().retention_audit(limit=limit)

    # ── Stats ─────────────────────────────────────────────────────────

    def stats(self) -> Dict[str, int]:
        return self.get_backend().stats()

    def close(self) -> None:
        """Close the storage backend."""
        if self._backend is not None:
            self._backend.close()
            self._backend = None
            self._initialized = False
