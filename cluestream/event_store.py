"""
CLUESTREAM — bounded, private, disk-backed event spooling.

The spool is a faithful ordered copy of parsed events. It is *derived* data: if it is
lost or corrupted the original evidence files are still hashed in the manifest and can
be re-parsed. It is never used as evidence itself and is never stored under the report
root, so it cannot be served through report endpoints.

Security properties implemented here:
  * spool root is created 0700, checked for symlinks, and resolved against its parent;
  * the database file is created with O_EXCL|O_NOFOLLOW and mode 0600;
  * a restrictive umask is used while sqlite creates journal/WAL side files, and every
    spool file is re-chmodded to 0600 after writes;
  * SQLite ``journal_mode=DELETE`` is used (no persistent WAL file);
  * disk exhaustion and configured spool limits raise SpoolError — never silent loss;
  * close() removes files individually (never following symlinks) and then the dir.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

SPOOL_PREFIX = "cluestream-spool-"
DB_NAME = "events.sqlite3"


class SpoolError(Exception):
    """Spool creation, write, read, limit or cleanup failure.

    Deliberately NOT a RuntimeError: LogParser catches RuntimeError for encrypted
    ZIP members, and a spool budget failure must never be swallowed as a parse error.
    """


@contextlib.contextmanager
def _private_umask():
    """Restrict side files created by sqlite. Restored immediately (short critical section)."""
    old = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(old)


def _safe_root(root: Path) -> Path:
    if not isinstance(root, Path):
        root = Path(root)
    if root.is_symlink():
        raise SpoolError("spool root is a symlink")
    path = root.resolve()
    if path.is_symlink():
        raise SpoolError("spool root is a symlink")
    try:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        raise SpoolError(f"cannot create spool directory: {exc}") from exc
    os.chmod(path, 0o700)
    if path.is_symlink() or not path.is_dir():
        raise SpoolError("spool root is not a private directory")
    return path


def _file_path(root: Path, name: str) -> Path:
    if "/" in name or "\\" in name or name in (".", ".."):
        raise SpoolError("unsafe spool filename")
    target = root / name
    if target.is_symlink():
        raise SpoolError("spool file is a symlink")
    if target.resolve().parent != root.resolve():
        raise SpoolError("spool path escapes its directory")
    return target


def _harden_files(root: Path) -> None:
    """0600 for every spool file, 0700 for the root. Never follows symlinks."""
    try:
        os.chmod(root, 0o700)
        for child in root.iterdir():
            if child.is_symlink():
                raise SpoolError("symlink found in spool directory")
            if child.is_file():
                os.chmod(child, 0o600)
    except OSError as exc:
        raise SpoolError(f"cannot harden spool files: {exc}") from exc


def new_spool_path(base: Optional[str] = None) -> Path:
    """Create an empty private spool directory outside the report root."""
    parent = Path(base or tempfile.gettempdir()).resolve()
    return _safe_root(parent / f"{SPOOL_PREFIX}{os.getpid()}-{time.time_ns()}-{os.urandom(4).hex()}")


def cleanup_stale_spools(base: Optional[str] = None, max_age_seconds: float = 86400) -> int:
    """Remove abandoned spool directories (interrupted jobs). Only our own prefix."""
    parent = Path(base or tempfile.gettempdir())
    removed = 0
    try:
        entries = list(parent.iterdir())
    except OSError:
        return 0
    cutoff = time.time() - max(0.0, float(max_age_seconds))
    for entry in entries:
        if not entry.name.startswith(SPOOL_PREFIX) or entry.is_symlink():
            continue
        try:
            if not entry.is_dir() or entry.stat().st_mtime > cutoff:
                continue
            remove_spool_tree(entry)
            removed += 1
        except OSError:
            continue
    return removed


def remove_spool_tree(root: Path) -> None:
    """Delete spool files individually; refuse symlinks and paths outside the root."""
    path = Path(root).resolve()
    if path.is_symlink() or not path.is_dir():
        raise SpoolError("refusing to clean a non-directory spool path")
    for child in path.iterdir():
        if child.is_symlink():
            raise SpoolError("refusing to follow a symlink during spool cleanup")
        if child.is_file():
            child.unlink()
        elif child.is_dir():
            remove_spool_tree(child)
    path.rmdir()


def ensure_spool_dir(config: Dict[str, Any]):
    """Return (config_for_worker, owned_root).

    The parent creates and owns the private spool directory and injects it into a
    *copy* of the config, so it can delete it even if the worker is killed by a
    timeout/cancellation. A worker (or a thread-mode caller) that receives an
    already-injected spool_dir does not create a second one and does not own it.
    """
    processing = dict(config.get("processing") or {})
    if str(processing.get("mode", "auto")).lower() == "never":
        return config, None
    if processing.get("spool_dir"):
        return config, None
    root = new_spool_path()
    processing["spool_dir"] = str(root)
    cfg = dict(config)
    cfg["processing"] = processing
    return cfg, root


class EventStore:
    """Append-only SQLite spool with private permissions and explicit limits."""

    def __init__(self, root: Path, max_mb: int = 0, batch_size: int = 5000):
        self.root = _safe_root(root)
        self.max_mb = max(0, int(max_mb))
        self.batch_size = max(1, int(batch_size))
        self._pending: List[tuple] = []
        self._count = 0
        self._closed = False
        db = _file_path(self.root, DB_NAME)
        if db.exists():
            raise SpoolError("spool database already exists")
        try:
            fd = os.open(str(db), os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         getattr(os, "O_NOFOLLOW", 0), 0o600)
            os.close(fd)
            with _private_umask():
                # Sources and the periodic flush thread share this spool;
                # DurableEventBuffer serialises access with its RLock.
                self._conn = sqlite3.connect(
                    str(db), timeout=30, isolation_level=None,
                    check_same_thread=False,
                )
                self._conn.execute("PRAGMA journal_mode=DELETE")
                self._conn.execute("PRAGMA synchronous=OFF")
                self._conn.execute(
                    "CREATE TABLE events ("
                    "seq INTEGER PRIMARY KEY, event_id TEXT, source_file TEXT, line_number INTEGER,"
                    "source_offset INTEGER, timestamp TEXT, event_type TEXT,"
                    "source_ip TEXT, dest_ip TEXT, username TEXT, hostname TEXT,"
                    "raw_sha256 TEXT, payload TEXT NOT NULL)")
        except (OSError, sqlite3.Error) as exc:
            raise SpoolError(f"cannot initialise spool: {exc}") from exc
        _harden_files(self.root)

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

    def _check_budget(self) -> None:
        if self.max_mb and self.size_bytes > self.max_mb * 1024 * 1024:
            raise SpoolError(f"spool disk limit exceeded ({self.max_mb} MB)")

    def append(self, event: Any) -> None:
        if not isinstance(event, dict):
            event = event.to_dict()  # ParsedEvent -> dict, done exactly once
        raw = event.get("raw") or ""
        digest = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest() if raw else ""
        self._pending.append((
            self._count + 1,
            str(event.get("event_id") or ""),
            str(event.get("source_file") or ""),
            int(event.get("line_number") or 0),
            int(event.get("source_offset") or 0) or None,
            str(event.get("timestamp") or "") or None,
            str(event.get("event_type") or ""),
            event.get("source_ip"), event.get("dest_ip"),
            event.get("username"), event.get("hostname"),
            digest,
            json.dumps(event, default=str, separators=(",", ":")),
        ))
        self._count += 1
        if len(self._pending) >= self.batch_size:
            self.flush()

    def flush(self) -> None:
        if not self._pending:
            return
        try:
            with _private_umask():
                self._conn.executemany(
                    "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", self._pending)
            self._pending.clear()
            _harden_files(self.root)
            self._check_budget()
        except sqlite3.OperationalError as exc:
            raise SpoolError(f"spool write failed (disk space or I/O): {exc}") from exc
        except OSError as exc:
            raise SpoolError(f"spool write failed: {exc}") from exc

    def count(self) -> int:
        return self._count

    def get_by_seq(self, seq: int) -> Dict[str, Any]:
        """Fetch one event by its absolute stored sequence number.

        Unlike ``get_at`` this remains stable after ``delete_up_to`` removes
        consumed rows, which is what the durable streaming queue relies on.
        """
        self.flush()
        try:
            row = self._conn.execute(
                "SELECT payload FROM events WHERE seq=?", (int(seq),)
            ).fetchone()
        except sqlite3.Error as exc:  # pragma: no cover - defensive
            raise SpoolError(f"spool read failed: {exc}") from exc
        if row is None:
            raise SpoolError("spool row missing")
        return json.loads(row[0])

    def remaining(self) -> int:
        """Number of rows still on disk (after consumed rows were deleted)."""
        self.flush()
        try:
            return int(self._conn.execute(
                "SELECT COUNT(*) FROM events"
            ).fetchone()[0])
        except sqlite3.Error as exc:  # pragma: no cover - defensive
            raise SpoolError(f"spool count failed: {exc}") from exc

    def delete_up_to(self, seq: int) -> int:
        """Delete all rows with ``seq <= seq`` and return the count removed."""
        self.flush()
        try:
            cur = self._conn.execute("DELETE FROM events WHERE seq<=?", (int(seq),))
            return max(0, int(cur.rowcount))
        except sqlite3.Error as exc:  # pragma: no cover - defensive
            raise SpoolError(f"spool delete failed: {exc}") from exc

    def get_at(self, index: int) -> Dict[str, Any]:
        if index < 0:
            index += self._count
        if index < 0 or index >= self._count:
            raise IndexError(index)
        try:
            row = self._conn.execute(
                "SELECT payload FROM events WHERE seq=?", (index + 1,)).fetchone()
        except sqlite3.Error as exc:
            raise SpoolError(f"spool read failed: {exc}") from exc
        if row is None:
            raise SpoolError("spool row missing")
        return json.loads(row[0])

    def iter_events(self) -> Iterator[Dict[str, Any]]:
        self.flush()
        try:
            cursor = self._conn.execute("SELECT payload FROM events ORDER BY seq")
            while True:
                rows = cursor.fetchmany(self.batch_size)
                if not rows:
                    break
                for row in rows:
                    yield json.loads(row[0])
        except sqlite3.Error as exc:
            raise SpoolError(f"spool read failed: {exc}") from exc

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._conn.close()
        except sqlite3.Error:
            pass
        remove_spool_tree(self.root)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


class OrderedEventSequence:
    """Lazy view over a source sequence in cached index order (no event copies)."""

    def __init__(self, source, order: List[int], times: List[Any]):
        self._source = source
        self._order = order
        self._times = times

    def __len__(self) -> int:
        return len(self._order)

    def __iter__(self) -> Iterator[Dict[str, Any]]:
        for index in self._order:
            yield self._source[index]

    def __getitem__(self, index):
        if isinstance(index, slice):
            return [self._source[self._order[i]] for i in range(*index.indices(len(self)))]
        return self._source[self._order[index]]


class SpillableEventBuffer:
    """List-backed until a threshold, then a private SQLite spool. Sequence-like."""

    def __init__(self, threshold: int = 200000, batch_size: int = 5000,
                 max_spool_mb: int = 0, spool_dir: Optional[str] = None):
        self.threshold = max(1, int(threshold))
        self.batch_size = max(1, int(batch_size))
        self.max_spool_mb = max(0, int(max_spool_mb))
        self.spool_dir = spool_dir
        self._memory: List[Dict[str, Any]] = []
        self._store: Optional[EventStore] = None
        self._sort_cache: Optional[tuple] = None

    @property
    def spilled(self) -> bool:
        return self._store is not None

    def append(self, event: Any) -> None:
        if not isinstance(event, dict):
            event = event.to_dict()
        if self._store is not None:
            self._store.append(event)
            return
        if len(self._memory) < self.threshold:
            self._memory.append(event)
            return
        store = EventStore(new_spool_path(self.spool_dir),
                           max_mb=self.max_spool_mb, batch_size=self.batch_size)
        try:
            for item in self._memory:
                store.append(item)
            store.flush()
        except BaseException:
            store.close()
            raise
        self._store = store
        self._memory.clear()
        self._store.append(event)   # the event that triggered the spill must not be lost

    def __iter__(self) -> Iterator[Dict[str, Any]]:
        return self._store.iter_events() if self._store else iter(self._memory)

    def __len__(self) -> int:
        return self._store.count() if self._store else len(self._memory)

    def __getitem__(self, index):
        if isinstance(index, slice):
            return list(self)[index]
        if self._store:
            return self._store.get_at(index)
        return self._memory[index]

    def iter_events(self) -> Iterator[Dict[str, Any]]:
        return iter(self)

    def sorted_index(self, ts_func) -> tuple:
        """Cache (order, times) using the *same* timestamp function as detectors.

        Sorting keys and tie-breaking are identical to detections._common._sort_with_ts:
        a stable sort of range(len(events)) keyed by the parsed timestamps.
        """
        if self._sort_cache is None:
            times = [ts_func(e) for e in self]
            order = sorted(range(len(times)), key=times.__getitem__)
            self._sort_cache = (order, times)
        return self._sort_cache

    def close(self) -> None:
        self._sort_cache = None
        if self._store is not None:
            self._store.close()
            self._store = None
        self._memory.clear()
