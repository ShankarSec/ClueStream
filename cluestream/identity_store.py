"""
Phase 4B3 — private SQLite identity store.

Canonical identity strings are authoritative database keys; SHA-256 is computed
only as a deterministic output signature and is never used as sole equality proof.
All files live in a 0700 directory with 0600 database files and are removed by the
owner (analysis/job) on success, failure, cancellation and timeout.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .event_store import _harden_files, _safe_root, remove_spool_tree

IDENTITY_PREFIX = "cluestream-identity-"
DB_NAME = "identity.sqlite3"
LIFECYCLE_FILE = "lifecycle.json"
MAX_LIFECYCLE_EVENTS = 50


def _tag(value: str, limit: int = 24) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", str(value or "unknown"))[:limit] or "unknown"


def record_lifecycle_event(root, event: str, **fields) -> None:
    """Append a bounded debug event to an existing lifecycle log (test/debug only)."""
    path = Path(root) / LIFECYCLE_FILE
    if not path.is_file() or path.is_symlink():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        events = data.get("events", [])
        if len(events) >= MAX_LIFECYCLE_EVENTS:
            return
        events.append({"t": round(time.time(), 3), "event": event,
                       "thread": threading.current_thread().name, **fields})
        fd = os.open(str(path), os.O_WRONLY | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"events": events}, fh, default=str)
    except Exception:
        pass  # instrumentation must never affect analysis results


def _init_lifecycle(root: Path, debug: bool, component: str, run_id: str, job_id: str) -> None:
    if not debug:
        return
    path = root / LIFECYCLE_FILE
    if path.exists() or path.is_symlink():
        return
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"events": [{
                "t": round(time.time(), 3), "event": "root_created",
                "component": _tag(component), "pid": os.getpid(),
                "process_identity": f"{os.getpid()}:{threading.current_thread().name}",
                "run_id": _tag(run_id), "job_id": _tag(job_id),
            }]}, fh, default=str)
    except OSError:
        pass


class IdentitySpoolError(Exception):
    """Identity storage/limit failure. Not a RuntimeError (never swallowed as a parse error)."""


def new_identity_path(base: Optional[str] = None, component: str = "analysis",
                      run_id: str = "", job_id: str = "", debug: bool = False) -> Path:
    parent = Path(base or tempfile.gettempdir()).resolve()
    name = (f"{IDENTITY_PREFIX}{os.getpid()}-{_tag(component)}-{time.time_ns()}-"
            f"{os.urandom(4).hex()}-{_tag(run_id, 12)}")
    root = _safe_root(parent / name)
    _init_lifecycle(root, debug, component, run_id, job_id)
    return root


def cleanup_stale_identity_roots(base: Optional[str] = None, max_age_seconds: float = 300) -> int:
    parent = Path(base or tempfile.gettempdir())
    removed = 0
    try:
        entries = list(parent.iterdir())
    except OSError:
        return 0
    cutoff = time.time() - max(0.0, float(max_age_seconds))
    for entry in entries:
        if not entry.name.startswith(IDENTITY_PREFIX) or entry.is_symlink() or not entry.is_dir():
            continue
        try:
            if entry.stat().st_mtime > cutoff:
                continue
            remove_spool_tree(entry)
            removed += 1
        except OSError:
            continue
    return removed


def ensure_identity_root(config: Dict[str, Any], component: str = "analysis",
                         run_id: str = "", job_id: str = ""):
    """Parent-owned root injection, mirroring Phase 2 spool ownership."""
    inv = dict(config.get("investigation") or {})
    if str(inv.get("mode", "legacy")).lower() != "enhanced" or not inv.get("include_enrichments"):
        return config, None  # legacy mode: no identity store, no temp files
    if inv.get("identity_dir"):
        return config, None
    root = new_identity_path(component=component, run_id=run_id, job_id=job_id,
                             debug=bool(inv.get("debug_identity_lifecycle", False)))
    inv["identity_dir"] = str(root)
    cfg = dict(config)
    cfg["investigation"] = inv
    return cfg, root


class IdentityStore:
    """Bounded SQLite identity accumulation and verification."""

    def __init__(self, root: Path, *, max_rows: int = 1_000_000,
                 max_mb: int = 256, batch_size: int = 5000,
                 debug: bool = False, component: str = "", run_id: str = "", job_id: str = ""):
        self.root = _safe_root(root)
        self.debug = bool(debug)
        record_lifecycle_event(self.root, "store_created", component=_tag(component),
                               pid=os.getpid(), run_id=_tag(run_id), job_id=_tag(job_id))
        self.max_rows = max(1, int(max_rows))
        self.max_mb = max(0, int(max_mb))
        self.batch_size = max(1, int(batch_size))
        self._pending: List[Tuple[str, str, int]] = []
        self._index_pending: List[Tuple[str, str]] = []
        self._closed = False
        db = self.root / DB_NAME
        if db.exists() or db.is_symlink():
            raise IdentitySpoolError("identity database already exists")
        try:
            fd = os.open(str(db), os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         getattr(os, "O_NOFOLLOW", 0), 0o600)
            os.close(fd)
            old = os.umask(0o077)
            try:
                self._conn = sqlite3.connect(str(db), timeout=30, isolation_level=None)
                self._conn.execute("PRAGMA journal_mode=DELETE")
                self._conn.execute("PRAGMA synchronous=OFF")
                self._conn.execute(
                    "CREATE TABLE identities (group_id TEXT, identity TEXT, occurrences INTEGER,"
                    " PRIMARY KEY(group_id, identity))")
                self._conn.execute(
                    "CREATE TABLE index_entries (canonical_key TEXT, alert_id TEXT,"
                    " PRIMARY KEY(canonical_key, alert_id))")
            finally:
                os.umask(old)
            _harden_files(self.root)
            record_lifecycle_event(self.root, "db_initialized", pid=os.getpid(),
                                   run_id=_tag(run_id), job_id=_tag(job_id))
        except (OSError, sqlite3.Error) as exc:
            raise IdentitySpoolError(f"cannot initialise identity store: {exc}") from exc

    @property
    def size_bytes(self) -> int:
        total = 0
        try:
            for child in self.root.iterdir():
                if child.is_file() and not child.is_symlink():
                    total += child.stat().st_size
        except OSError:
            pass
        return total

    def _rows(self) -> int:
        try:
            return (int(self._conn.execute("SELECT COUNT(*) FROM identities").fetchone()[0])
                    + int(self._conn.execute("SELECT COUNT(*) FROM index_entries").fetchone()[0])
                    + len(self._pending) + len(self._index_pending))
        except sqlite3.Error as exc:
            raise IdentitySpoolError(f"identity read failed: {exc}") from exc

    def _check_limits(self) -> None:
        if self._rows() > self.max_rows:
            raise IdentitySpoolError("identity row limit reached")
        if self.max_mb and self.size_bytes > self.max_mb * 1024 * 1024:
            raise IdentitySpoolError("identity disk limit reached")

    def add(self, group_id: str, identity: str) -> bool:
        """Upsert one canonical identity. Returns False when a limit prevents it."""
        try:
            if self._rows() >= self.max_rows:
                return False
        except IdentitySpoolError:
            return False
        self._pending.append((str(group_id), str(identity), 1))
        if len(self._pending) >= self.batch_size:
            self.flush()
        return True

    def add_index(self, canonical_key: str, alert_id: str) -> bool:
        if not canonical_key or not alert_id:
            return False
        try:
            if self._rows() >= self.max_rows:
                return False
        except IdentitySpoolError:
            return False
        self._index_pending.append((str(canonical_key), str(alert_id)))
        if len(self._index_pending) >= self.batch_size:
            self.flush()
        return True

    def flush(self) -> None:
        try:
            if self._pending:
                self._conn.executemany(
                    "INSERT INTO identities (group_id, identity, occurrences) VALUES (?,?,?) "
                    "ON CONFLICT(group_id, identity) DO UPDATE SET occurrences=occurrences+1",
                    self._pending)
                self._pending.clear()
            if self._index_pending:
                self._conn.executemany(
                    "INSERT OR IGNORE INTO index_entries VALUES (?,?)", self._index_pending)
                self._index_pending.clear()
            _harden_files(self.root)
            self._check_limits()
        except sqlite3.OperationalError as exc:
            self._pending.clear()
            self._index_pending.clear()
            raise IdentitySpoolError(f"identity write failed (disk space or I/O): {exc}") from exc
        except OSError as exc:
            raise IdentitySpoolError(f"identity write failed: {exc}") from exc

    def signature(self, group_id: str) -> Dict[str, Any]:
        """Deterministic signature over canonical identities + occurrence counts."""
        self.flush()
        import hashlib
        digest = hashlib.sha256()
        unique = 0
        total = 0
        try:
            cursor = self._conn.execute(
                "SELECT identity, occurrences FROM identities WHERE group_id=? ORDER BY identity",
                (str(group_id),))
            while True:
                rows = cursor.fetchmany(self.batch_size)
                if not rows:
                    break
                for identity, occurrences in rows:
                    digest.update(str(identity).encode("utf-8"))
                    digest.update(b"|")
                    digest.update(str(int(occurrences)).encode("ascii"))
                    digest.update(b"\n")
                    unique += 1
                    total += int(occurrences)
        except sqlite3.Error as exc:
            raise IdentitySpoolError(f"identity read failed: {exc}") from exc
        return {
            "signature": digest.hexdigest(),
            "signature_method": "sorted_set",
            "identity_version": 1,
            "unique_count": unique,
            "total_count": total,
            "multiplicity": total - unique,
        }

    def contains(self, group_id: str, identity: str) -> bool:
        try:
            return self._conn.execute(
                "SELECT 1 FROM identities WHERE group_id=? AND identity=?",
                (str(group_id), str(identity))).fetchone() is not None
        except sqlite3.Error as exc:
            raise IdentitySpoolError(f"identity verification failed: {exc}") from exc

    def index_candidates(self, canonical_key: str) -> List[str]:
        self.flush()
        try:
            rows = self._conn.execute(
                "SELECT alert_id FROM index_entries WHERE canonical_key=? ORDER BY alert_id",
                (str(canonical_key),)).fetchall()
            return [str(r[0]) for r in rows]
        except sqlite3.Error as exc:
            raise IdentitySpoolError(f"identity index read failed: {exc}") from exc

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        record_lifecycle_event(self.root, "cleanup_initiated", pid=os.getpid())
        try:
            self.flush()
        except IdentitySpoolError:
            pass
        except Exception:
            record_lifecycle_event(self.root, "cleanup_failed", pid=os.getpid())
            raise
        try:
            self._conn.close()
        except sqlite3.Error:
            pass
        try:
            remove_spool_tree(self.root)  # successful completion is evidenced by root absence
        except Exception:
            record_lifecycle_event(self.root, "cleanup_failed", pid=os.getpid())
            raise
