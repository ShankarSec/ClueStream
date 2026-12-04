"""Abstract storage backend interface for ClueStream (Phase 5).

Defines the contract that all storage backends must implement:
SQLite (default), PostgreSQL (future), or in-memory (testing/Phase 3).

All methods are pure interface declarations with no implementation.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional


class StorageBackend(ABC):
    """Abstract base class for ClueStream storage backends.

    Implementations must be thread-safe and handle their own connection
    management. All data is stored with UTC timestamps.
    """

    @abstractmethod
    def initialize(self) -> None:
        """Initialize the storage backend (create tables, connect, etc.).

        Called once before any other operations.
        """
        raise NotImplementedError

    # ── Alerts ────────────────────────────────────────────────────────

    @abstractmethod
    def store_alert(self, alert: Dict[str, Any]) -> str:
        """Store a detection alert and return its ID."""
        raise NotImplementedError

    @abstractmethod
    def get_alerts(
        self,
        limit: int = 100,
        offset: int = 0,
        severity: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve alerts with optional filtering and pagination.

        Returns newest-first.
        """
        raise NotImplementedError

    # ── IOCs ──────────────────────────────────────────────────────────

    @abstractmethod
    def store_ioc(self, ioc: Dict[str, Any]) -> str:
        """Store an indicator of compromise and return its ID."""
        raise NotImplementedError

    @abstractmethod
    def get_iocs(
        self,
        type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve IOCs, optionally filtered by type."""
        raise NotImplementedError

    # ── Cases ─────────────────────────────────────────────────────────

    @abstractmethod
    def create_case(self, case: Dict[str, Any]) -> str:
        """Create a new investigation case and return its ID."""
        raise NotImplementedError

    @abstractmethod
    def get_case(self, case_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a case by ID. Returns None if not found."""
        raise NotImplementedError

    @abstractmethod
    def list_cases(
        self,
        limit: int = 100,
        offset: int = 0,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List cases with optional status filtering and pagination."""
        raise NotImplementedError

    @abstractmethod
    def update_case(
        self,
        case_id: str,
        updates: Dict[str, Any],
    ) -> bool:
        """Update a case's fields. Returns True if found and updated."""
        raise NotImplementedError

    # ── Evidence ──────────────────────────────────────────────────────

    @abstractmethod
    def store_evidence(
        self,
        case_id: str,
        evidence: Dict[str, Any],
    ) -> str:
        """Store evidence linked to a case and return its ID.

        Evidence records include filename, SHA-256 hash, and description
        for integrity verification.
        """
        raise NotImplementedError

    @abstractmethod
    def list_evidence(
        self,
        case_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List evidence, optionally filtered by case ID."""
        raise NotImplementedError

    # ── Raw evidence vault (Phase 5) ──────────────────────────────────
    # Non-abstract with default failures so third-party backends written
    # before Phase 5 keep importing and instantiating.

    def store_raw_evidence(self, alert_id: str, payload: Dict[str, Any],
                           ttl_hours: int = 72,
                           vault_key: Optional[bytes] = None) -> str:
        raise NotImplementedError("backend does not support raw evidence")

    def get_raw_evidence(self, evidence_id: str,
                         vault_key: Optional[bytes] = None) -> Optional[Dict[str, Any]]:
        raise NotImplementedError("backend does not support raw evidence")

    def list_raw_evidence(self, alert_id: Optional[str] = None,
                          limit: int = 100) -> List[Dict[str, Any]]:
        raise NotImplementedError("backend does not support raw evidence")

    def purge_expired_raw_evidence(self, now_iso: Optional[str] = None) -> int:
        raise NotImplementedError("backend does not support retention")

    def retention_audit(self, limit: int = 100) -> List[Dict[str, Any]]:
        raise NotImplementedError("backend does not support retention audit")

    # ── Stats ─────────────────────────────────────────────────────────

    @abstractmethod
    def stats(self) -> Dict[str, int]:
        """Return storage statistics (counts per table)."""
        raise NotImplementedError

    @abstractmethod
    def close(self) -> None:
        """Close the storage backend and release resources."""
        raise NotImplementedError


__all__ = [
    "StorageBackend",
]
