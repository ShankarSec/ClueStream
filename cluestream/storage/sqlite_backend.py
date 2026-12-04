"""SQLite storage backend for ClueStream live mode (Phase 5).

Provides persistent storage for alerts, IOCs, cases, and evidence using
SQLite. All data is stored with UTC timestamps and uses parameterized
queries to prevent SQL injection.

Thread-safe: all operations acquire a single lock before accessing the
connection. Suitable for single-process, multi-threaded HTTP server usage.
"""
from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .backend import StorageBackend
from .evidence_vault import seal, unseal

LOG = logging.getLogger(__name__)

__all__ = [
    "SQLiteBackend",
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _generate_id() -> str:
    return str(uuid.uuid4())


class SQLiteBackend(StorageBackend):
    """SQLite implementation of the StorageBackend interface.

    Creates the following tables on initialization:
      * alerts — detection alerts from the pipeline
      * iocs — indicators of compromise
      * cases — investigation cases
      * evidence — evidence linked to cases with SHA-256 hashes

    The database file is created at the specified path. Parent directories
    are created automatically.
    """

    def __init__(self, db_path: str = "./cluestream_live.db"):
        self.db_path = str(db_path)
        self._conn: Optional[sqlite3.Connection] = None
        self._lock = threading.Lock()
        self._initialized = False

    # ── Lifecycle ─────────────────────────────────────────────────────

    def initialize(self) -> None:
        """Initialize the SQLite database and create all tables."""
        if self._initialized:
            return

        # Ensure parent directory exists
        db_parent = Path(self.db_path).parent
        if str(db_parent) not in ("", "."):
            db_parent.mkdir(parents=True, exist_ok=True)

        self._conn = sqlite3.connect(
            self.db_path,
            check_same_thread=False,
            isolation_level=None,  # autocommit mode; we manage transactions
        )
        self._conn.row_factory = sqlite3.Row
        # Enable WAL mode for better concurrent read performance
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA foreign_keys=ON")

        self._create_tables()
        self._initialized = True
        LOG.info("SQLiteBackend initialized: %s", self.db_path)

    def _create_tables(self) -> None:
        """Create all database tables if they don't exist."""
        assert self._conn is not None
        cur = self._conn.cursor()

        # Alerts table
        cur.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                alert_type TEXT NOT NULL,
                name TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'MEDIUM',
                confidence INTEGER DEFAULT 0,
                description TEXT,
                rationale TEXT,
                recommendation TEXT,
                mitre_attack TEXT,
                source_ip TEXT,
                username TEXT,
                timestamp TEXT,
                raw_data TEXT,
                created_at TEXT NOT NULL
            )
        """)
        cur.execute("CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts(source_ip)")

        # IOCs table
        cur.execute("""
            CREATE TABLE IF NOT EXISTS iocs (
                id TEXT PRIMARY KEY,
                type TEXT NOT NULL,
                value TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'MEDIUM',
                confidence INTEGER DEFAULT 0,
                source TEXT,
                created_at TEXT NOT NULL
            )
        """)
        cur.execute("CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_iocs_created ON iocs(created_at DESC)")

        # Cases table
        cur.execute("""
            CREATE TABLE IF NOT EXISTS cases (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL DEFAULT '',
                description TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'open',
                severity TEXT NOT NULL DEFAULT 'MEDIUM',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        cur.execute("CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_cases_created ON cases(created_at DESC)")

        # Evidence table
        cur.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                filename TEXT NOT NULL DEFAULT '',
                sha256 TEXT NOT NULL DEFAULT '',
                description TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
            )
        """)
        cur.execute("CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_evidence_sha256 ON evidence(sha256)")

        # Phase 5: encrypted, expiring raw evidence linked to alerts only.
        cur.execute("""
            CREATE TABLE IF NOT EXISTS raw_evidence (
                id TEXT PRIMARY KEY,
                alert_id TEXT NOT NULL,
                payload BLOB NOT NULL,
                sha256 TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
            )
        """)
        cur.execute("CREATE INDEX IF NOT EXISTS idx_raw_evidence_alert ON raw_evidence(alert_id)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_raw_evidence_expiry ON raw_evidence(expires_at)")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS retention_audit (
                id TEXT PRIMARY KEY,
                action TEXT NOT NULL,
                purged INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
        """)

        self._conn.commit()

    def close(self) -> None:
        """Close the database connection."""
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
                self._conn = None
                self._initialized = False

    # ── Alerts ────────────────────────────────────────────────────────

    def store_alert(self, alert: Dict[str, Any]) -> str:
        """Store a detection alert and return its ID."""
        alert_id = _generate_id()
        now = _now_iso()
        raw_data = json.dumps(alert, ensure_ascii=False, default=str)

        with self._lock:
            assert self._conn is not None
            self._conn.execute("""
                INSERT INTO alerts (
                    id, alert_type, name, severity, confidence,
                    description, rationale, recommendation,
                    mitre_attack, source_ip, username, timestamp,
                    raw_data, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert_id,
                str(alert.get("alert_type", "UNKNOWN")),
                str(alert.get("name", "Untitled Alert")),
                str(alert.get("severity", "MEDIUM")),
                int(alert.get("confidence", 0)),
                str(alert.get("description", "")),
                str(alert.get("rationale", "")),
                str(alert.get("recommendation", "")),
                str(alert.get("mitre_attack", "")),
                str(alert.get("source_ip", "")),
                str(alert.get("username", "")),
                str(alert.get("timestamp", now)),
                raw_data,
                now,
            ))
        return alert_id

    def get_alerts(
        self,
        limit: int = 100,
        offset: int = 0,
        severity: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve alerts with optional severity filter, newest first."""
        with self._lock:
            assert self._conn is not None
            if severity:
                cur = self._conn.execute("""
                    SELECT * FROM alerts
                    WHERE severity = ?
                    ORDER BY created_at DESC
                    LIMIT ? OFFSET ?
                """, (severity, int(limit), int(offset)))
            else:
                cur = self._conn.execute("""
                    SELECT * FROM alerts
                    ORDER BY created_at DESC
                    LIMIT ? OFFSET ?
                """, (int(limit), int(offset)))
            return [dict(row) for row in cur.fetchall()]

    # ── IOCs ──────────────────────────────────────────────────────────

    def store_ioc(self, ioc: Dict[str, Any]) -> str:
        """Store an indicator of compromise and return its ID."""
        ioc_id = _generate_id()
        now = _now_iso()

        with self._lock:
            assert self._conn is not None
            self._conn.execute("""
                INSERT INTO iocs (
                    id, type, value, severity, confidence, source, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                ioc_id,
                str(ioc.get("type", "unknown")),
                str(ioc.get("value", "")),
                str(ioc.get("severity", "MEDIUM")),
                int(ioc.get("confidence", 0)),
                str(ioc.get("source", "")),
                now,
            ))
        return ioc_id

    def get_iocs(
        self,
        type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve IOCs, optionally filtered by type."""
        with self._lock:
            assert self._conn is not None
            if type:
                cur = self._conn.execute("""
                    SELECT * FROM iocs WHERE type = ?
                    ORDER BY created_at DESC
                """, (type,))
            else:
                cur = self._conn.execute("""
                    SELECT * FROM iocs ORDER BY created_at DESC
                """)
            return [dict(row) for row in cur.fetchall()]

    # ── Cases ─────────────────────────────────────────────────────────

    def create_case(self, case: Dict[str, Any]) -> str:
        """Create a new investigation case and return its ID."""
        case_id = _generate_id()
        now = _now_iso()

        with self._lock:
            assert self._conn is not None
            self._conn.execute("""
                INSERT INTO cases (
                    id, title, description, status, severity,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                case_id,
                str(case.get("title", "")),
                str(case.get("description", "")),
                str(case.get("status", "open")),
                str(case.get("severity", "MEDIUM")),
                now,
                now,
            ))
        return case_id

    def get_case(self, case_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a case by ID. Returns None if not found."""
        with self._lock:
            assert self._conn is not None
            cur = self._conn.execute(
                "SELECT * FROM cases WHERE id = ?", (case_id,)
            )
            row = cur.fetchone()
            return dict(row) if row else None

    def list_cases(
        self,
        limit: int = 100,
        offset: int = 0,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List cases with optional status filtering, newest first."""
        with self._lock:
            assert self._conn is not None
            if status:
                cur = self._conn.execute("""
                    SELECT * FROM cases
                    WHERE status = ?
                    ORDER BY created_at DESC
                    LIMIT ? OFFSET ?
                """, (status, int(limit), int(offset)))
            else:
                cur = self._conn.execute("""
                    SELECT * FROM cases
                    ORDER BY created_at DESC
                    LIMIT ? OFFSET ?
                """, (int(limit), int(offset)))
            return [dict(row) for row in cur.fetchall()]

    def update_case(
        self,
        case_id: str,
        updates: Dict[str, Any],
    ) -> bool:
        """Update a case's fields. Returns True if found and updated."""
        if not updates:
            return False

        allowed_fields = {"title", "description", "status", "severity"}
        set_parts: List[str] = []
        values: List[Any] = []

        for field in allowed_fields:
            if field in updates:
                set_parts.append(f"{field} = ?")
                values.append(str(updates[field]))

        if not set_parts:
            return False

        set_parts.append("updated_at = ?")
        values.append(_now_iso())
        values.append(case_id)

        with self._lock:
            assert self._conn is not None
            cur = self._conn.execute(
                f"UPDATE cases SET {', '.join(set_parts)} WHERE id = ?",
                values,
            )
            return cur.rowcount > 0

    # ── Evidence ──────────────────────────────────────────────────────

    def store_evidence(
        self,
        case_id: str,
        evidence: Dict[str, Any],
    ) -> str:
        """Store evidence linked to a case and return its ID."""
        evidence_id = _generate_id()
        now = _now_iso()

        with self._lock:
            assert self._conn is not None
            self._conn.execute("""
                INSERT INTO evidence (
                    id, case_id, filename, sha256, description, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
            """, (
                evidence_id,
                str(case_id),
                str(evidence.get("filename", "")),
                str(evidence.get("sha256", "")),
                str(evidence.get("description", "")),
                now,
            ))
        return evidence_id

    def list_evidence(
        self,
        case_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List evidence, optionally filtered by case ID."""
        with self._lock:
            assert self._conn is not None
            if case_id:
                cur = self._conn.execute("""
                    SELECT * FROM evidence
                    WHERE case_id = ?
                    ORDER BY created_at DESC
                """, (case_id,))
            else:
                cur = self._conn.execute("""
                    SELECT * FROM evidence ORDER BY created_at DESC
                """)
            return [dict(row) for row in cur.fetchall()]

    # ── Raw evidence vault (Phase 5) ──────────────────────────────────

    def store_raw_evidence(
        self,
        alert_id: str,
        payload: Dict[str, Any],
        ttl_hours: int = 72,
        vault_key: Optional[bytes] = None,
    ) -> str:
        """Seal alert-linked raw events and store them with an expiry time."""
        if vault_key is None:
            raise ValueError("vault_key is required to store raw evidence")
        canonical = json.dumps(
            payload, ensure_ascii=False, default=str,
            sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        blob = seal(canonical, vault_key)
        now = datetime.now(timezone.utc)
        expires = now + timedelta(hours=max(1, int(ttl_hours)))
        evidence_id = _generate_id()
        with self._lock:
            assert self._conn is not None
            self._conn.execute("""
                INSERT INTO raw_evidence
                    (id, alert_id, payload, sha256, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                evidence_id, str(alert_id), blob, digest,
                now.isoformat(), expires.isoformat(),
            ))
        return evidence_id

    def get_raw_evidence(
        self,
        evidence_id: str,
        vault_key: Optional[bytes] = None,
    ) -> Optional[Dict[str, Any]]:
        """Verify, decrypt and return one raw-evidence record."""
        if vault_key is None:
            raise ValueError("vault_key is required to read raw evidence")
        with self._lock:
            assert self._conn is not None
            row = self._conn.execute(
                "SELECT * FROM raw_evidence WHERE id = ?", (evidence_id,)
            ).fetchone()
        if row is None:
            return None
        raw = unseal(bytes(row["payload"]), vault_key)
        if hashlib.sha256(raw).hexdigest() != row["sha256"]:
            raise ValueError("raw evidence SHA-256 mismatch")
        return {
            "id": row["id"],
            "alert_id": row["alert_id"],
            "payload": json.loads(raw.decode("utf-8")),
            "sha256": row["sha256"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
        }

    def list_raw_evidence(
        self,
        alert_id: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """List raw-evidence metadata without decrypting or returning payloads."""
        with self._lock:
            assert self._conn is not None
            if alert_id:
                cur = self._conn.execute("""
                    SELECT id, alert_id, sha256, created_at, expires_at
                    FROM raw_evidence WHERE alert_id = ?
                    ORDER BY created_at DESC LIMIT ?
                """, (alert_id, int(limit)))
            else:
                cur = self._conn.execute("""
                    SELECT id, alert_id, sha256, created_at, expires_at
                    FROM raw_evidence ORDER BY created_at DESC LIMIT ?
                """, (int(limit),))
            return [dict(row) for row in cur.fetchall()]

    def purge_expired_raw_evidence(self, now_iso: Optional[str] = None) -> int:
        """Delete expired raw evidence and record the action in the audit table."""
        cutoff = now_iso or datetime.now(timezone.utc).isoformat()
        with self._lock:
            assert self._conn is not None
            cur = self._conn.execute(
                "DELETE FROM raw_evidence WHERE expires_at <= ?", (cutoff,)
            )
            count = int(cur.rowcount)
            if count:
                self._conn.execute("""
                    INSERT INTO retention_audit (id, action, purged, created_at)
                    VALUES (?, ?, ?, ?)
                """, (_generate_id(), "purge_expired", count, _now_iso()))
        return count

    def retention_audit(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Return recent retention actions for audit review."""
        with self._lock:
            assert self._conn is not None
            cur = self._conn.execute("""
                SELECT id, action, purged, created_at FROM retention_audit
                ORDER BY created_at DESC LIMIT ?
            """, (int(limit),))
            return [dict(row) for row in cur.fetchall()]

    # ── Stats ─────────────────────────────────────────────────────────

    def stats(self) -> Dict[str, int]:
        """Return storage statistics (counts per table)."""
        with self._lock:
            assert self._conn is not None
            counts: Dict[str, int] = {}
            for table in ("alerts", "iocs", "cases", "evidence",
                          "raw_evidence", "retention_audit"):
                cur = self._conn.execute(f"SELECT COUNT(*) FROM {table}")
                counts[table] = cur.fetchone()[0]
            return counts
