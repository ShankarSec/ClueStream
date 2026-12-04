"""
CLUESTREAM — Enhanced Log Parser
Multi-format, evidence-traced ingestion pipeline.
Supports: syslog, JSON/NDJSON, CSV, Windows evtx-text, CloudTrail,
          Sysmon, Active Directory, Apache, Nginx, IIS, DNS, Firewall, VPN, Zeek, Suricata.
"""
from __future__ import annotations

import csv
import gzip
import io
import ipaddress
import itertools
from functools import lru_cache
import hashlib
import json
import re
import tempfile
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from . import linefmt, structured, xmlevents
from .core.models import ParsedEvent
from .event_store import SpoolError
from .normalize import finalize_norm


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _safe_strptime(text: str, fmt: str) -> Optional[datetime]:
    try:
        return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


MAX_LINE_LENGTH = 8192          # hard cap applied before any regex runs
# Decompression guard:
#   * decompressed text per input file (max_decompressed_mb) ... 256 MB
#   * decompressed text per ZIP member / archive ............... same 256 MB
#   * ZIP member count ................................ 1000
#   * compression ratio per member .................... 500:1
MAX_INPUT_MB = 256
MAX_ZIP_MEMBERS = 1000
MAX_ZIP_RATIO = 500


class InputTooLarge(OSError):
    """Raised when a (compressed) input expands beyond the configured limit."""

_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}


class _SyslogClock:
    """
    Infers the missing year of classic syslog timestamps for ONE input stream.

    Logs are assumed to be (mostly) chronological. The starting year is the latest
    year for which the first timestamp is not in the future relative to `reference`
    (the file's mtime). When the month/day jumps backwards by more than ~6 months
    the year is incremented (Dec 31 -> Jan 1 rollover). An explicit integer
    `default_year` disables inference.
    """

    # AUD-TIME-01: a packaged dataset may carry a 1980 mtime (a stable build
    # timestamp, not the true event time). Inferring a year from it produced
    # fabricated 1979 events. Years before this floor are never emitted.
    MIN_PLAUSIBLE_YEAR = 1995

    def __init__(self, reference: Optional[datetime] = None, default_year="auto"):
        reference = (reference or datetime.now(timezone.utc)).astimezone(timezone.utc)
        self.reference_source = "file_mtime"
        if reference.year < self.MIN_PLAUSIBLE_YEAR:
            # A clearly stale/sentinel mtime is not evidence of the log's year.
            reference = datetime.now(timezone.utc)
            self.reference_source = "current_time_fallback"
        self.reference = reference
        self.fixed_year = None if str(default_year).lower() == "auto" else int(default_year)
        self.year: Optional[int] = self.fixed_year
        self.prev: Optional[Tuple[int, int, int]] = None
        self.last_raw = ""
        self.last_status = "unknown"

    def resolve(self, tok: str) -> Optional[datetime]:
        self.last_raw = tok
        parts = tok.split()
        if len(parts) != 3 or parts[0] not in _MONTHS:
            self.last_status = "invalid"
            return None
        try:
            month, day = _MONTHS[parts[0]], int(parts[1])
            hh, mm, ss = (int(x) for x in parts[2].split(":"))
        except ValueError:
            self.last_status = "invalid"
            return None
        if self.fixed_year is None:
            if self.year is None:
                self.year = self.reference.year
                if self._build(self.year, month, day, hh, mm, ss) is None:
                    self.year -= 1
                else:
                    cand = self._build(self.year, month, day, hh, mm, ss)
                    if cand and cand > self.reference + timedelta(days=1):
                        self.year -= 1
            ordinal = (month * 31 + day) * 86400 + hh * 3600 + mm * 60 + ss
            if self.prev is not None and ordinal < self.prev[0] - 183 * 86400:
                self.year += 1
            self.prev = (ordinal, month, day)
        result = self._build(self.year, month, day, hh, mm, ss) or \
            self._build(self.year - 1, month, day, hh, mm, ss)
        if result is None or result.year < self.MIN_PLAUSIBLE_YEAR:
            # Explicit unknown/invalid state instead of a fabricated date.
            self.last_status = "invalid_year"
            return None
        self.last_status = "year_inferred" if self.fixed_year is None else "year_explicit"
        return result

    @staticmethod
    def _build(year, month, day, hh, mm, ss):
        try:
            return datetime(year, month, day, hh, mm, ss, tzinfo=timezone.utc)
        except ValueError:
            return None


_IPADDR = (r"(?:\d{1,3}(?:\.\d{1,3}){3}"
           r"|(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:\.\d{1,3}){0,3})")


@lru_cache(maxsize=131072)
def _norm_ip(text: Optional[str]) -> Optional[str]:
    """Validate an IPv4/IPv6 literal; strip zone ids and ::ffff: v4-mapping. None if invalid."""
    if not text:
        return None
    text = text.strip().strip("[]").split("%")[0]
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return str(addr.ipv4_mapped)
    return str(addr)


def _client_token_to_ip(token: str) -> Optional[str]:
    """Apache/nginx print the client as 'ip', 'ip:port' or (IPv6) 'addr:port'; return just the address."""
    if token.startswith("["):                      # bracketed IPv6, optionally with a port: [2001:db8::1]:5555
        end = token.find("]")
        return _norm_ip(token[1:end]) if end > 0 else None
    ip = _norm_ip(token)
    if ip:                                          # note: an unbracketed 'IPv6:port' is ambiguous and read as one address
        return ip
    head, _, tail = token.rpartition(":")
    return _norm_ip(head) if head and tail.isdigit() else None


_CLF_TS = "%d/%b/%Y:%H:%M:%S %z"


@lru_cache(maxsize=262144)
def _clf_ts(text: str) -> Optional[datetime]:
    """Apache/Nginx Common Log Format timestamp, e.g. 04/Nov/2026:10:00:00 +0000.

    strptime is expensive and access logs repeat timestamps heavily (hundreds of
    lines share a second). Memoising by the literal token keeps the parser output
    identical while turning hundreds of thousands of strptime calls into tens of
    thousands. The cache is bounded so memory stays predictable.
    """
    try:
        return datetime.strptime(text.strip(), _CLF_TS).astimezone(timezone.utc)
    except (ValueError, TypeError):
        try:
            return datetime.strptime(text.strip().split()[0], "%d/%b/%Y:%H:%M:%S").replace(tzinfo=timezone.utc)
        except (ValueError, TypeError, IndexError):
            return None


def _iso_ts(text: str) -> Optional[datetime]:
    if not text:
        return None
    text = text.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (ValueError, TypeError):
        return None


def _numeric_ts(val) -> Optional[datetime]:
    try:
        stamp = float(val)
        if stamp > 10_000_000_000:
            stamp /= 1000
        return datetime.fromtimestamp(stamp, tz=timezone.utc)
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def _resolve_ts(val) -> Optional[datetime]:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    if isinstance(val, (int, float)):
        return _numeric_ts(val)
    s = str(val).strip()
    dt = _iso_ts(s)
    if dt:
        return dt
    dt = _safe_strptime(s, "%Y-%m-%d %H:%M:%S")
    if dt:
        return dt
    dt = _safe_strptime(s, "%Y-%m-%d")
    return dt


# ─── Ingestion Stats ──────────────────────────────────────────────────────────

@dataclass
class FileStats:
    path:        str
    lines_read:  int = 0
    parsed:      int = 0
    malformed:   int = 0
    unrecognized: int = 0
    skipped:     int = 0      # blank lines, comments, format headers/directives (not data)
    truncated:   int = 0
    limit_reached: bool = False
    ok:          bool = True
    error:       str  = ""
    # v4.0.0: a file skipped because the global event budget was exhausted is NOT a
    # parse failure. It is reported explicitly as SKIP so ingestion statistics stay honest.
    skipped_by_limit: bool = False
    note:        str  = ""
    # Phase 2: observable accounting. Exact where computable, otherwise 0 with
    # skipped_by_limit=True (never an invented number).
    events_emitted: int = 0
    events_skipped: int = 0
    # Multiline records are ONE event spanning several source lines. Count them
    # separately so line-based quality_pct is not mistaken for record coverage.
    multiline_records: int = 0
    bytes_read:    int = 0
    bytes_unread:  int = 0
    partial:       bool = False


@dataclass
class IngestionStats:
    files:       List[FileStats] = field(default_factory=list)

    @property
    def total_lines(self) -> int:
        """Data lines: everything read except blank lines, comments and format headers."""
        return sum(max(f.lines_read - f.skipped, 0) for f in self.files)

    @property
    def total_skipped(self) -> int:
        return sum(f.skipped for f in self.files)

    @property
    def total_parsed(self) -> int:
        return sum(f.parsed for f in self.files)

    @property
    def total_malformed(self) -> int:
        return sum(f.malformed for f in self.files)

    @property
    def total_unrecognized(self) -> int:
        return sum(f.unrecognized for f in self.files)

    @property
    def total_multiline_records(self) -> int:
        """Number of multiline records joined into single canonical events."""
        return sum(f.multiline_records for f in self.files)

    @property
    def quality_pct(self) -> float:
        total = self.total_lines
        if total == 0:
            return 100.0
        return round((self.total_parsed / total) * 100, 1)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "lines_read":    self.total_lines,
            "skipped_lines": self.total_skipped,
            "parsed":        self.total_parsed,
            "malformed":     self.total_malformed,
            "unrecognized":  self.total_unrecognized,
            "multiline_records": self.total_multiline_records,
            "quality_pct":   self.quality_pct,
            "per_file": [
                {
                    "path":        f.path,
                    "lines_read":  max(f.lines_read - f.skipped, 0),
                    "skipped":     f.skipped,
                    "unrecognized": f.unrecognized,
                    "parsed":      f.parsed,
                    "malformed":   f.malformed,
                    "truncated":   f.truncated,
                    "limit_reached": f.limit_reached,
                    "skipped_by_limit": f.skipped_by_limit,
                    "events_emitted": f.events_emitted,
                    "events_skipped": f.events_skipped,
                    "multiline_records": f.multiline_records,
                    "bytes_read":    f.bytes_read,
                    "bytes_unread":  f.bytes_unread,
                    "partial":       f.partial,
                    "ok":          f.ok,
                    "error":       f.error,
                    "note":        f.note,
                }
                for f in self.files
            ],
        }


# ─── Core Parser ──────────────────────────────────────────────────────────────

SUPPORTED_EXT = {
    # AUD-ING-01: .jsonl is per-line JSON and has always been parsed correctly when
    # passed as a file, but it was missing from the discovery allow-list. As a
    # result of `analyze <dir>` silently skipped .jsonl datasets.
    ".log", ".txt", ".json", ".jsonl", ".ndjson", ".csv",
    ".xml", ".syslog", ".tsv", ".gz", ".zip", ".evtx", ".pcap", ".pcapng", ".7z",
}

_IPv4 = _IPADDR  # historical name: now matches IPv4 and IPv6

# ── Custom multiline IDS/IPS "EVENT #" block (real SOC training format) ────────
# Some mixed IDS/IPS logs interleave single-line records with a structured,
# multi-line alert block delimited by box-drawing rules. One block is ONE alert:
#   ════════════════════════════════════════════════════════════════════════
#   [2024-01-15 00:00:33.144245] EVENT #7
#   Sensor: IPS-PERIMETER-02 | Interface: eth0 | Action: Reset
#   ...
#   ════════════════════════════════════════════════════════════════════════
# The opening/closing rules are formatting, not data. The header line is the
# reliable block start; the next rule line closes it.
_BOX_SEP_RE = re.compile(r"^[═]{5,}$")
_EVENT_BLOCK_HEADER_RE = re.compile(
    r"^\[(?P<ts>[^\]]+)\]\s+EVENT\s*#\s*(?P<id>\d+)\b", re.IGNORECASE)
_EVENT_ENDPOINT_RE = re.compile(
    r"^(?P<ip>\S+?):(?P<port>\d+)\b(?:\s+\((?P<host>[^)]*)\))?(?:\s+\[(?P<geo>[^\]]*)\])?")
_EVENT_PIPE_KV_RE = re.compile(r"^\s*([^:|][^:]*?):\s*(.*?)\s*$")


def _iter_lines(fh, cap: int):
    """Yield (line, truncated, discarded_chars).

    Never holds more than cap+1 chars of a line in memory. The discarded count is
    returned so the caller can charge the *entire* expanded stream to the
    decompression-bomb budget (a newline-free line used to bypass the guard).
    """
    while True:
        raw = fh.readline(cap + 1)
        if not raw:
            return
        truncated = False
        discarded = 0
        if len(raw) > cap and not raw.endswith("\n"):
            truncated = True
            while True:                                  # discard the rest of the line
                rest = fh.readline(65536)
                if not rest:
                    break
                discarded += len(rest)
                if rest.endswith("\n"):
                    break
        yield raw, truncated, discarded


class _Chain:
    """Text stream made of an already-read prefix followed by the rest of a file object (readline only)."""

    def __init__(self, prefix: str, fh) -> None:
        self._buf = prefix
        self._pos = 0
        self._fh = fh

    def readline(self, size: int = -1) -> str:
        if self._pos < len(self._buf):
            nl = self._buf.find("\n", self._pos)
            end = len(self._buf) if nl < 0 else nl + 1
            if size is not None and size >= 0 and end - self._pos > size:
                end = self._pos + size
            chunk = self._buf[self._pos:end]
            self._pos = end
            if self._pos >= len(self._buf):
                self._buf, self._pos = "", 0
                if not chunk.endswith("\n") and (size is None or size < 0 or len(chunk) < size):
                    chunk += self._fh.readline(-1 if size is None or size < 0 else size - len(chunk))
            return chunk
        return self._fh.readline(size) if size is not None and size >= 0 else self._fh.readline()


class LogParser:
    """
    Stateless multi-format log parser.
    Call parse_file() to get a list of ParsedEvent and FileStats.
    """

    def __init__(self, default_year="auto", max_line_length: int = MAX_LINE_LENGTH,
                 max_input_mb: float = MAX_INPUT_MB):
        self.max_input_chars = int(max_input_mb * 1024 * 1024)
        self._chars_read = 0
        self.default_year = default_year
        self.max_line_length = max(int(max_line_length), 256)
        self._clock = _SyslogClock(default_year=default_year)
        self._reset_stream_state()

    @staticmethod
    def _stamp_provenance(ev, raw_ts: Optional[str], clock=None) -> None:
        """Attach original value, validity and timezone to a timestamped event.

        AUD-TIME-02: keeps existence/validity separate from the parsed value so
        an inferred or missing year can never masquerade as a source fact.
        """
        if raw_ts:
            ev.extra["raw_timestamp"] = raw_ts
            ev.norm["original_timestamp"] = raw_ts
        if ev.timestamp is None:
            ev.norm["timestamp_status"] = "unknown"
            ev.norm["timestamp_precision"] = "none"
            ev.norm["timezone"] = None
        else:
            ev.norm["timestamp_status"] = getattr(clock, "last_status", "parsed") or "parsed"
            ev.norm["timestamp_precision"] = (
                "microsecond" if ev.timestamp.microsecond else "second")
            ev.norm["timezone"] = "UTC"
            if clock is not None and getattr(clock, "reference_source", "") == "current_time_fallback":
                ev.norm["timestamp_year_source"] = "current_time_fallback"
            elif clock is not None:
                ev.norm["timestamp_year_source"] = clock.reference_source

    def _reset_stream_state(self) -> None:
        self._zeek_fields: List[str] = []
        self._zeek_path = ""
        self._vpc_fields: Optional[List[str]] = None
        self._mysql = linefmt.MySQLState()
        self._mysql_active = False
        self._doc_mode_limit = 32 * 1024 * 1024
        # Multiline IDS/IPS EVENT # accumulator: (lineno, raw line) pairs for the
        # block currently being read, or None when outside a block. Reset per file
        # so a truncated block in one file never leaks into the next.
        self._event_block_lines: Optional[List[tuple]] = None
        self._event_block_start: int = 0

    def parse_file(self, path: str, max_events: Optional[int] = None, sink=None):
        """Parse one file into ``sink`` (a list or a SpillableEventBuffer).

        ``sink`` is optional and additive: existing callers still receive a list of
        ParsedEvent. A spillable buffer implements append()/__len__ and is therefore
        a drop-in destination for all parsing branches.
        """
        p = Path(path)
        stats = FileStats(path=path)
        events = sink if sink is not None else []
        try:
            ref = datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc)
        except OSError:
            ref = None
        self._clock = _SyslogClock(reference=ref, default_year=self.default_year)
        self._chars_read = 0
        self._max_events = max_events

        try:
            if p.suffix.lower() == ".gz":
                with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
                    self._process_stream(fh, path, events, stats)
            elif p.suffix.lower() == ".zip":
                with zipfile.ZipFile(p) as zf:
                    infos = [i for i in zf.infolist() if not i.is_dir()]
                    if len(infos) > MAX_ZIP_MEMBERS:
                        raise InputTooLarge(f"zip has {len(infos)} members (limit {MAX_ZIP_MEMBERS})")
                    seen_members: Set[str] = set()
                    for info in infos:
                        name = info.filename
                        # AUD-ZIP-01: reject traversal/absolute/duplicate entries
                        # and nested archives before decompressing anything.
                        clean = name.replace("\\", "/")
                        if clean in seen_members:
                            stats.ok = False
                            stats.error = f"duplicate archive member rejected: {name[:80]}"
                            continue
                        seen_members.add(clean)
                        if Path(clean).suffix.lower() in (".zip", ".gz", ".tar", ".bz2", ".xz"):
                            stats.ok = False
                            stats.error = f"nested archive member not processed: {name[:80]}"
                            continue
                        # AUD-ZIP-02: member names are NEVER used as filesystem
                        # paths (no extraction). Traversal/absolute components
                        # are reduced to a safe display label, so the content
                        # can still be analysed without touching the filesystem.
                        safe_label = re.sub(r"[^A-Za-z0-9._-]", "_",
                                            clean.rsplit("/", 1)[-1])[:80] or "member"
                        if info.file_size > self.max_input_chars:
                            raise InputTooLarge(
                                f"zip member {name[:60]} expands beyond {self.max_input_chars // (1024*1024)} MB")
                        if info.compress_size and info.file_size / info.compress_size > MAX_ZIP_RATIO:
                            raise InputTooLarge(f"zip member {name[:60]} exceeds compression ratio {MAX_ZIP_RATIO}:1")
                        with zf.open(name) as raw:   # name keeps legacy monkeypatch hooks intact
                            text_fh = io.TextIOWrapper(raw, encoding="utf-8-sig", errors="replace")
                            self._process_stream(text_fh, f"{path}:{safe_label}", events, stats)
            elif p.suffix.lower() == ".csv":
                with open(p, "r", encoding="utf-8-sig", errors="replace") as fh:
                    self._process_csv(fh, path, events, stats)
            elif p.suffix.lower() == ".7z":
                # Secure extraction into a private temporary directory, then
                # parse every member through the same normalisation path.
                from .web.archive7z import extract_7z
                with tempfile.TemporaryDirectory(prefix="cs_cli_7z_") as tmp_dir:
                    for rel in extract_7z(p.read_bytes(), Path(tmp_dir)):
                        child = Path(tmp_dir) / rel
                        child_events, child_stats = self.parse_file(
                            str(child), max_events=self._max_events)
                        for child_event in child_events:
                            events.append(child_event)
                        for attr in ("parsed", "malformed", "unrecognized", "skipped",
                                     "lines_read", "bytes_read", "truncated"):
                            setattr(stats, attr, getattr(stats, attr) + getattr(child_stats, attr))
                        if not child_stats.ok:
                            stats.ok = False
                            stats.error = child_stats.error
            elif p.suffix.lower() in (".evtx", ".pcap", ".pcapng"):
                from .evtx_parser import parse_evtx, to_json_lines as evtx_lines
                from .pcap_parser import parse_pcap, to_json_lines as pcap_lines
                if p.suffix.lower() == ".evtx":
                    binary_events, errors = parse_evtx(p)
                    lines = list(evtx_lines(binary_events))
                else:
                    binary_events, errors, summary = parse_pcap(p)
                    lines = list(pcap_lines(binary_events))
                    summary_event = {
                        "timestamp": binary_events[0]["timestamp"] if binary_events else None,
                        "event_id": f"CAPTURE-SUMMARY-{hashlib.sha256(str(summary).encode()).hexdigest()[:10]}",
                        "event_type": "network_capture_summary",
                        "_cs_event_type": "network_capture_summary",
                        "_cs_service": "network",
                        "capture_summary": summary,
                        "raw": f"Decoded {summary['packets_decoded']} packet(s) from {p.name}",
                    }
                    lines.append(json.dumps(summary_event, ensure_ascii=False))
                if errors:
                    stats.error = "; ".join(errors[:3])
                self._process_stream(io.StringIO("\n".join(lines)), path, events, stats)
            else:
                with open(p, "r", encoding="utf-8-sig", errors="replace") as fh:
                    self._process_stream(fh, path, events, stats)
        except SpoolError:
            raise  # a spool budget failure is never a parse failure
        except PermissionError:
            # An unreadable input is a hard error rather than a partial result.
            # Re-raise with a basename-only message: the original OSError embeds
            # the full local path, which must not be disclosed in CLI output or
            # job failure reasons. All other OSErrors remain bounded and are
            # reported through stats.error below.
            raise PermissionError(
                f"cannot read {Path(path).name}: permission denied") from None
        except (OSError, UnicodeDecodeError, zipfile.BadZipFile, EOFError,
                RuntimeError, NotImplementedError, ValueError) as exc:
            # RuntimeError: encrypted ZIP member without a password.
            # NotImplementedError: unsupported ZIP compression method.
            # ValueError: malformed binary container (bad EVTX/PCAP signature).
            stats.ok = False
            # OSError messages embed the full local path; keep the basename only
            # so reports do not disclose the investigator's directory layout.
            stats.error = str(exc).replace(str(path), Path(path).name)

        stats.events_emitted = stats.parsed + stats.malformed + stats.unrecognized
        stats.bytes_read = self._chars_read
        stats.partial = bool(stats.limit_reached or not stats.ok or stats.truncated)
        return events, stats

    def parse_text(self, text: str, source: str = "<stream>") -> Tuple[List[ParsedEvent], FileStats]:
        """Parse raw log text (one line or a whole text stream) into events.

        This is the public, streaming-friendly counterpart of :meth:`parse_file`.
        It uses the same normalisation path and the same resource caps, so a
        syslog message received over the network is treated exactly like the
        same line read from a file.
        """
        stats = FileStats(path=source)
        events: List[ParsedEvent] = []
        self._clock = _SyslogClock(default_year=self.default_year)
        self._chars_read = 0
        self._max_events = None
        try:
            self._process_stream(io.StringIO(text), source, events, stats)
        except SpoolError:
            raise
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            stats.ok = False
            stats.error = str(exc)
        stats.events_emitted = stats.parsed + stats.malformed + stats.unrecognized
        stats.bytes_read = self._chars_read
        stats.partial = bool(stats.limit_reached or not stats.ok or stats.truncated)
        return events, stats

    def parse_event_dict(
        self, obj: Dict[str, Any], source: str = "<stream>"
    ) -> List[ParsedEvent]:
        """Parse one already-decoded JSON event from an agent or forwarder.

        Accepts flat ClueStream fields, vendor aliases understood by
        :mod:`cluestream.structured`, Sysmon JSON (``EventID`` + ``Image``),
        CloudTrail records and generic JSON. Every original field is retained
        in ``extra`` and a SHA-256 of the compact representation is recorded.
        """
        raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False,
                         default=str)[: self.max_line_length]
        self._clock = _SyslogClock(default_year=self.default_year)
        self._chars_read = len(raw)
        self._max_events = None
        digest = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()
        stats = FileStats(path=source)
        events: List[ParsedEvent] = []
        for record in structured.unwrap_document(obj):
            for ev in self._json_record_events(record, raw, source, 1):
                ev.extra["source_record_number"] = 1
                ev.extra["raw_sha256"] = digest
                ev.extra.setdefault("source", source)
                self._store(ev, events, stats)
        return events

    def _process_stream(
        self,
        fh,
        source: str,
        events: List[ParsedEvent],
        stats: FileStats,
    ) -> None:
        self._reset_stream_state()
        fh = self._maybe_document(fh, source, events, stats)
        if fh is None:
            return
        cap = self.max_line_length
        for lineno, (raw, truncated, discarded) in enumerate(_iter_lines(fh, cap), start=1):
            if self._max_events is not None and len(events) >= self._max_events:
                stats.limit_reached = True
                break
            if lineno == 1:
                raw = raw.lstrip("\ufeff")          # UTF-8 BOM (gz / zip members)
            self._chars_read += len(raw) + discarded
            if self._chars_read > self.max_input_chars:
                raise InputTooLarge(
                    f"input expands beyond {self.max_input_chars // (1024 * 1024)} MB (decompression-bomb guard)")
            line = raw.rstrip("\n\r")
            stats.lines_read += 1
            if truncated:
                stats.truncated += 1
            stripped = line.strip()

            # ── Custom multiline IDS/IPS EVENT # block ──────────────────────────────
            # Accumulate the block's lines and emit ONE canonical event on the closing
            # separator. This runs before every single-line dispatch, so detail lines
            # (which otherwise became separate "unknown" or misparsed events) are kept
            # together and the original text is preserved in the event's `raw` field.
            if _BOX_SEP_RE.match(stripped):
                if self._event_block_lines is not None:
                    block = self._event_block_lines
                    start = self._event_block_start
                    self._event_block_lines = None
                    self._flush_event_block(block, source, start, events, stats)
                else:
                    stats.skipped += 1          # opening rule / formatting only
                continue
            if _EVENT_BLOCK_HEADER_RE.match(stripped):
                self._event_block_lines = [(lineno, line)]
                self._event_block_start = lineno
                continue
            if self._event_block_lines is not None:
                self._event_block_lines.append((lineno, line))
                continue
            # ── end multiline block handling ────────────────────────────────────────

            if not stripped:
                stats.skipped += 1
                continue
            if stripped.startswith("#"):
                self._directive(stripped, line)
                stats.skipped += 1
                continue
            if self._is_header(stripped):
                stats.skipped += 1
                continue
            res = self._parse_line(line, source, lineno)
            for ev in (res if isinstance(res, list) else [res]):
                self._store(ev, events, stats)

        # A file can end mid-block (truncated capture). Emit what was actually
        # observed rather than silently dropping the partial record.
        if self._event_block_lines is not None:
            block = self._event_block_lines
            start = self._event_block_start
            self._event_block_lines = None
            self._flush_event_block(block, source, start, events, stats)

    @staticmethod
    def _normalize_event_ips(ev) -> None:
        """Validate IPs without losing the original value.

        An invalid literal is NOT a reason to discard an otherwise valid event: the
        original string is preserved in both ``extra`` and ``norm`` with an explicit
        validation result, and the address field is set to None so no detector can
        treat it as a real IP.
        """
        for field_name in ("source_ip", "dest_ip"):
            raw = getattr(ev, field_name, None)
            if raw is None or raw == "":
                setattr(ev, field_name, None)
                continue
            normalized = _norm_ip(raw)
            if normalized is None:
                ev.extra[f"raw_{field_name}"] = raw
                ev.extra[f"{field_name}_validation"] = "invalid"
                ev.norm[f"{field_name}_raw"] = raw
                ev.norm[f"{field_name}_validation"] = "invalid"
                setattr(ev, field_name, None)
            else:
                ev.extra[f"{field_name}_validation"] = "valid"
                ev.norm[f"{field_name}_validation"] = "valid"
                setattr(ev, field_name, normalized)

    def _store(self, ev, events: List[ParsedEvent], stats: FileStats) -> None:
        if not ev:
            stats.unrecognized += 1
            return
        self._normalize_event_ips(ev)
        finalize_norm(ev)
        if ev.event_type == "malformed":
            stats.malformed += 1
        elif ev.event_type == "unknown":
            stats.unrecognized += 1
        else:
            stats.parsed += 1
        events.append(ev)

    # ── whole-document JSON ({"Records":[...]}, arrays, pretty-printed objects) ──────────────────────────────

    def _maybe_document(self, fh, source: str, events: List[ParsedEvent], stats: FileStats):
        """Return the stream to continue line-by-line, or None when the content was consumed as one JSON document."""
        # v4.0.0 security: the document probe must honour the configured decompression
        # budget *while reading*, not after buffering up to 32 MB.
        budget = self.max_input_chars - self._chars_read
        if budget <= 0:
            raise InputTooLarge(
                f"input expands beyond {self.max_input_chars // (1024 * 1024)} MB (decompression-bomb guard)")
        doc_limit = min(self._doc_mode_limit, budget)
        head = fh.read(min(1 << 20, doc_limit + 1))
        if not head:
            return io.StringIO("")
        first = head.lstrip("\ufeff \t\r\n")[:1]
        if first not in ("[", "{", "<"):
            return _Chain(head, fh)
        remaining = max(doc_limit - len(head) + 1, 0)
        rest = fh.read(remaining) if remaining else ""
        text = head + rest
        if len(text) > doc_limit:
            return _Chain(text, fh)                      # too big for whole-document parsing: stream it line by line
        self._chars_read += len(text)
        if self._chars_read > self.max_input_chars:
            raise InputTooLarge(
                f"input expands beyond {self.max_input_chars // (1024 * 1024)} MB (decompression-bomb guard)")
        if first == "<":
            xml_recs = xmlevents.parse_event_xml(text.lstrip("\ufeff")) if xmlevents.looks_like_event_xml(text) else None
            if xml_recs is None:
                # Preserve the already-read prefix AND the rest of the stream. Returning only
                # StringIO(text) here silently discarded everything past the 32 MB read window.
                # The prefix is re-counted line-by-line by _process_stream, so undo it here.
                self._chars_read -= len(text)
                return _Chain(text, fh)                   # not (safe) event XML: ordinary line-by-line path
            for idx, rec in enumerate(xml_recs, start=1):
                if self._max_events is not None and len(events) >= self._max_events:
                    stats.limit_reached = True
                    try:
                        stats.events_skipped = max(0, len(xml_recs) - idx + 1)
                    except TypeError:
                        pass
                    break
                stats.lines_read += 1
                self._store(self._rec_to_event(rec, "", source, idx), events, stats)
            return None
        try:
            doc = json.loads(text.lstrip("\ufeff"))
        except (json.JSONDecodeError, RecursionError, ValueError):
            # NDJSON / truncated 32 MB window / not JSON at all: keep the consumed prefix and
            # continue with the remainder of the stream instead of dropping it.
            self._chars_read -= len(text)                 # re-counted by _process_stream
            return _Chain(text, fh)                       # normal line-by-line path
        records = structured.unwrap_document(doc)
        for idx, rec in enumerate(records, start=1):
            if self._max_events is not None and len(events) >= self._max_events:
                stats.limit_reached = True
                stats.events_skipped = max(0, len(records) - idx + 1)
                break
            stats.lines_read += 1
            raw = json.dumps(rec, separators=(",", ":"), ensure_ascii=False)[: self.max_line_length]
            before = len(events)
            remaining = None if self._max_events is None else max(0, self._max_events - len(events))
            raw_digest = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()
            for ev in self._json_record_events(rec, raw, source, idx, max_new=remaining):
                # Additive provenance: the record index is not a physical source line,
                # and the hash binds the event to the stored representation of the record.
                ev.extra["source_record_number"] = idx
                ev.extra["raw_sha256"] = raw_digest
                self._store(ev, events, stats)
            stats.lines_read += max(len(events) - before - 1, 0)    # records that expand to several events
        return None

    def _json_record_events(self, obj: Dict, raw: str, source: str, idx: int,
                            max_new: Optional[int] = None) -> List[ParsedEvent]:
        recs = structured.map_record(obj, raw)
        if recs:
            # Enforce the global event budget inside a record too: a single
            # vendor record can legitimately expand into thousands of events.
            if max_new is not None:
                recs = recs[:max_new]
            return [self._rec_to_event(r, raw, source, idx) for r in recs]
        ev = self._parse_json_obj(obj, raw, source, idx)
        return [ev] if ev else []

    def _rec_to_event(self, rec: Dict, line: str, source: str, lineno: int) -> ParsedEvent:
        ev = self._base_event(rec.get("raw") or line, source, lineno, rec["event_type"])
        ev.timestamp = rec.get("timestamp")
        ev.source_ip, ev.dest_ip = rec.get("source_ip"), rec.get("dest_ip")
        ev.username, ev.hostname = rec.get("username"), rec.get("hostname")
        ev.port, ev.service = rec.get("port"), rec.get("service")
        ev.extra.update(rec.get("extra") or {})
        if "command_line" in ev.extra and "commandline" not in ev.extra:
            ev.extra["commandline"] = ev.extra["command_line"]       # name used by the pre-2.3 detectors
        ev.norm.update(rec.get("norm") or {})
        # AUD-TIME-02: structured records keep their original timestamp string
        # and an explicit validity/precision state (no silent fabrication).
        self._stamp_provenance(ev, rec.get("extra", {}).get("original_timestamp") or
                               rec.get("extra", {}).get("raw_timestamp") or
                               (str(rec["timestamp"]) if rec.get("timestamp") else None))
        return ev

    # ── directives / headers ─────────────────────────────────────────────────────────────────────────────────

    def _directive(self, stripped: str, line: str) -> None:
        if stripped.startswith("#fields"):
            self._zeek_fields = stripped.split("\t")[1:]
        elif stripped.startswith("#path"):
            parts = stripped.split("\t")
            self._zeek_path = parts[1] if len(parts) > 1 else ""
        elif stripped.startswith("# "):
            # CLUESTREAM fix (AUD-PARSE-02): only genuine MySQL slow-log headers activate MySQL mode.
            # Previously any '# ...' comment did, causing the next log line to be classified as a SQL query.
            if self._mysql.feed_header(stripped):
                self._mysql_active = stripped.startswith(("# Time:", "# User@Host:", "# Query_time:"))

    def _is_header(self, stripped: str) -> bool:
        if linefmt.is_vpc_header(stripped):
            self._vpc_fields = stripped.split()
            return True
        return False

    def _ts_fn(self, tok: str):
        return self._clock.resolve(re.sub(r"\s+", " ", tok.strip()))

    def _process_csv(
        self,
        fh,
        source: str,
        events: List[ParsedEvent],
        stats: FileStats,
    ) -> None:
        first = fh.readline()
        names = None
        if first and re.match(r"^[^,\s]+@[^,\s]+,\d{4}-\d{2}-\d{2},\d+,", first):
            names = ["email", "signup_date", "login_count", "created_at", "last_login_at"]   # header-less sign-up export

        def _charged(lines):
            """CSV must obey the same byte budget as the streaming parser."""
            for line in lines:
                self._chars_read += len(line)
                if self._chars_read > self.max_input_chars:
                    raise InputTooLarge(
                        f"input expands beyond {self.max_input_chars // (1024 * 1024)} MB (decompression-bomb guard)")
                yield line

        reader = csv.DictReader(_charged(itertools.chain([first], fh)), fieldnames=names)
        for lineno, row in enumerate(reader, start=1 if names else 2):
            # CLUESTREAM fix (AUD-PARSE-01): the CSV branch must honour the same event budget
            # as the line/document branches; otherwise a .csv upload bypasses the memory guard.
            if self._max_events is not None and len(events) >= self._max_events:
                stats.limit_reached = True
                break
            stats.lines_read += 1
            ev = self._parse_csv_row(row, source, lineno)
            # Phase 2 (F-01): the CSV path now uses the common normalization/IP-validation
            # choke point. Invalid IPs are preserved in extra/norm, never silently dropped.
            self._store(ev, events, stats)

    _IIS_RE = re.compile(
        r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \S+ (?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|TRACE|CONNECT) \S+ \S+ \d+ \S+ \S+ .*? \d{3}(?: \d+){0,3}\s*$")

    def _parse_line(
        self, line: str, source: str, lineno: int
    ) -> Optional[ParsedEvent]:
        stripped = line.strip()

        # 1. JSON / NDJSON
        if stripped.startswith("{"):
            return self._parse_json(stripped, source, lineno)

        # 1b. formats added in 2.3.0 (cheap substring guards keep the hot path fast)
        new = self._parse_new_formats(line, stripped, source, lineno)
        if new is not None:
            return new

        # 2. Apache error log with timestamp bracket: [client 10.10.10.5] ...
        if "[client " in stripped or re.match(r"^\[\w{3}\s+\w{3}\s+\d+", stripped):
            return self._parse_apache_error_or_custom(line, source, lineno)

        # 3. DNS custom format: SRC=... QUERY=... TYPE=...
        m_dns = re.search(r"SRC=([0-9A-Fa-f:.]+)\s+QUERY=(\S+)\s+TYPE=(\S+)", line)
        if m_dns:
            return self._parse_dns(m_dns, line, source, lineno)

        # 4. Firewall / iptables format: SRC=... DST=... DPT=... or PROTO=...
        if "SRC=" in line and ("DST=" in line or "DPT=" in line):
            return self._parse_firewall(line, source, lineno)

        # 5. Sysmon dense XML/text format
        if "EventID=" in line and "Computer=" in line and re.search(r"\b(?:Image|CommandLine|ParentImage|ProcessGuid)=", line):
            return self._parse_sysmon_text(line, source, lineno)

        # 6. Windows / Active Directory Security event format: EventID=4768 / EventCode=4768
        if "EventID=" in line or "EventCode=" in line or "Security ID:" in line:
            return self._parse_windows_security(line, source, lineno)

        # 7. Syslog format (e.g. Oct 23 10:15:22 hostname prog[123]: msg)
        m_syslog = re.match(
            r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)",
            stripped,
        )
        if m_syslog:
            return self._parse_syslog(m_syslog, line, source, lineno)

        # 8a. IIS W3C extended log (default field order): date time s-ip method uri query port user c-ip UA status ...
        if self._IIS_RE.match(stripped):
            return self._parse_iis(line, source, lineno)

        # 8. YYYY-MM-DD HH:MM:SS prefix style
        m_dt = re.match(r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(.*)", stripped)
        if m_dt:
            return self._parse_datetime_prefix(m_dt, line, source, lineno)

        # 9. Standard Apache Combined / Common HTTP request
        if self._CLF_RE.match(stripped):
            return self._parse_apache(line, source, lineno)

        # 10. Nginx error log
        if re.match(r"^\d{4}/\d{2}/\d{2}", stripped):
            return self._parse_nginx(line, source, lineno)

        # 10c. Snort fast-alert format (AUD-ING-03).  Previously counted as
        # unrecognized, which destroyed the ingestion quality of mixed IDS logs.
        if re.match(r"^\d{2}/\d{2}/\d{4}-\d{2}:\d{2}:\d{2}\.\d+\s+\[\*\*\]", stripped):
            snort = self._parse_snort_fast(line, source, lineno)
            if snort is not None:
                return snort

        # 10b. Squid / native proxy access log (AUD-ING-02).  These lines were
        # previously either "unknown" or accidentally misparsed as key/value
        # records when the URL contained '=', destroying ingestion quality.
        if re.match(r"^\d{10}\.\d+\s+\d+\s+\S+", stripped):
            squid = self._parse_squid(line, source, lineno)
            if squid is not None:
                return squid

        # 11. Generic Key/Value
        kv = self._extract_kv(line)
        if kv:
            return self._parse_kv(kv, line, source, lineno)

        return self._base_event(line, source, lineno, "unknown")

    # ── JSON Parser ──────────────────────────────────────────────────────────

    def _parse_json(self, line: str, source: str, lineno: int):
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, RecursionError):
            return self._base_event(line, source, lineno, "malformed")
        if not isinstance(obj, dict):
            return self._base_event(line, source, lineno, "malformed")
        evs = self._json_record_events(obj, line, source, lineno)
        return evs if len(evs) != 1 else evs[0]

    def _parse_json_obj(self, obj: Dict, line: str, source: str, lineno: int) -> Optional[ParsedEvent]:
        ev = self._base_event(line, source, lineno, "json_event")
        if obj.get("_cs_event_type"):
            ev.event_type = str(obj["_cs_event_type"])[:80]
        if obj.get("_cs_service"):
            ev.service = str(obj["_cs_service"])[:80]

        for tf in ("timestamp", "@timestamp", "eventTime", "time", "created"):
            val = obj.get(tf)
            if val:
                ev.timestamp = _resolve_ts(val)
                break

        for f in ("sourceIPAddress", "source_ip", "src_ip", "ip", "src"):
            val = obj.get(f)
            if val and isinstance(val, str):
                ev.source_ip = val
                break

        for f in ("username", "user", "userName", "actor"):
            val = obj.get(f)
            if val and isinstance(val, str):
                ev.username = val
                break

        for f in ("hostname", "host", "computer", "device"):
            val = obj.get(f)
            if val and isinstance(val, str):
                ev.hostname = val
                break

        event_name = obj.get("eventName", "")
        event_src  = obj.get("eventSource", "")
        if event_name or (isinstance(event_src, str) and "amazonaws" in event_src):
            return self._parse_cloudtrail(obj, ev)

        ev_id = str(obj.get("event_id", ""))
        ev_type = str(obj.get("event_type", ""))
        if ev_id == "AUTH_LOGIN" or ev_type == "login":
            result = obj.get("result", "")
            ev.event_type = {
                "failure": "authentication_failure",
                "success": "authentication_success",
                "lockout_triggered": "account_lockout",
                "locked": "account_lockout",
            }.get(result, "auth_event")
            ev.source_ip = obj.get("ip") or ev.source_ip
            ev.service = "auth"
            return ev

        if "EventID" in obj and "Image" in obj:
            return self._parse_sysmon_json(obj, ev)

        event_type_field = obj.get("event_type", "")
        if event_type_field in ("alert", "dns", "http", "tls", "flow"):
            return self._parse_suricata(obj, ev)

        ev.service = obj.get("service") or ev.service
        ev.extra.update({k: v for k, v in obj.items() if k not in (
            "timestamp", "@timestamp", "source_ip", "username", "hostname")})
        return ev

    def _parse_cloudtrail(self, obj: dict, ev: ParsedEvent) -> ParsedEvent:
        identity = obj.get("userIdentity") or {}
        response = obj.get("responseElements") or {}
        event_name = obj.get("eventName", "")

        ev.username = (
            identity.get("userName")
            or identity.get("principalId")
            or ev.username
        )
        ev.source_ip = obj.get("sourceIPAddress") or ev.source_ip
        ev.service = "cloud"

        if "ConsoleLogin" in event_name or "signin" in str(obj.get("eventSource", "")).lower():
            result = ""
            if isinstance(response, dict):
                result = str(response.get("ConsoleLogin", "")).lower()
            ev.event_type = (
                "authentication_failure" if result == "failure"
                else "authentication_success" if result == "success"
                else "cloud_auth_event"
            )
        elif event_name in ("CreateUser", "CreateIAMUser"):
            ev.event_type = "cloud_account_created"
        elif event_name in ("PutUserPolicy", "AttachUserPolicy", "AttachRolePolicy"):
            ev.event_type = "cloud_privilege_change"
        elif event_name in ("CreateAccessKey",):
            ev.event_type = "cloud_persistence"
        elif event_name:
            ev.event_type = f"cloud_{event_name.lower()}"

        ev.extra["event_name"] = event_name
        ev.extra["aws_region"] = obj.get("awsRegion", "")
        return ev

    def _parse_sysmon_json(self, obj: dict, ev: ParsedEvent) -> ParsedEvent:
        eid = str(obj.get("EventID", ""))
        ev.service = "sysmon"
        ev.hostname = obj.get("Computer") or ev.hostname
        ev.extra["image"] = obj.get("Image", "")
        ev.extra["command_line"] = obj.get("CommandLine", "")
        ev.extra["parent_image"] = obj.get("ParentImage", "")
        ev.extra["event_id"] = eid

        event_map = {
            "1":  "process_creation", "3": "network_connection",
            "7":  "image_load", "8": "create_remote_thread",
            "10": "process_access", "11": "file_created",
            "12": "registry_event", "13": "registry_event",
            "14": "registry_event", "15": "file_stream_created",
            "17": "pipe_event", "18": "pipe_event",
            "22": "dns_event", "23": "file_delete", "25": "process_tamper",
        }
        ev.event_type = event_map.get(eid, f"sysmon_event_{eid}")
        return ev

    def _parse_suricata(self, obj: dict, ev: ParsedEvent) -> ParsedEvent:
        etype = obj.get("event_type", "")
        ev.service = "suricata"
        ev.source_ip = obj.get("src_ip") or ev.source_ip
        ev.dest_ip = obj.get("dest_ip")
        ev.port = obj.get("dest_port")
        ev.extra["proto"] = obj.get("proto", "")

        if etype == "alert":
            ev.event_type = "ids_alert"
            alert = obj.get("alert") or {}
            ev.extra["signature"] = alert.get("signature", "")
            ev.extra["category"]  = alert.get("category", "")
            ev.extra["severity"]  = alert.get("severity")
        elif etype == "dns":
            ev.event_type = "dns_query"
            dns = obj.get("dns") or {}
            ev.extra["domain"] = dns.get("rrname", "")
            ev.extra["record_type"] = dns.get("rrtype", "")
        elif etype == "http":
            ev.event_type = "http_request"
            http = obj.get("http") or {}
            ev.extra["http_method"] = http.get("http_method", "")
            ev.extra["url"] = http.get("url", "")
            ev.extra["http_status"] = http.get("status")
        return ev

    # ── Syslog ───────────────────────────────────────────────────────────────

    def _parse_syslog(self, m, line: str, source: str, lineno: int) -> ParsedEvent:
        ts_str, host, prog, pid, msg = m.groups()
        ev = self._base_event(line, source, lineno, "syslog")
        raw_ts = re.sub(r"\s+", " ", ts_str.strip())
        ev.timestamp = self._clock.resolve(raw_ts)
        self._stamp_provenance(ev, raw_ts, self._clock)
        ev.hostname  = host
        ev.service   = prog.split("/")[0].lower()
        ev.extra["program"] = prog
        ev.extra["pid"]     = pid
        ev.extra["msg"]     = msg

        self._enrich_auth_or_syslog(ev, msg, prog)
        return ev

    def _enrich_auth_or_syslog(self, ev: ParsedEvent, text: str, prog: str = ""):
        msg_lc = text.lower()

        # SSH / PAM authentication
        if any(k in msg_lc for k in ("failed password", "authentication failure", "invalid user")):
            ev.event_type = "authentication_failure"
            ev.service = "ssh" if "ssh" in prog.lower() or "sshd" in text.lower() else "auth"
            m2 = re.search(r"for(?:\s+(?:invalid\s+)?user)?\s+([a-zA-Z0-9._-]+)", text, re.I)
            if m2:
                ev.username = m2.group(1)
            m3 = re.search(rf"from\s+({_IPADDR})", text) or re.search(rf"rhost=({_IPADDR})", text)
            if m3:
                ev.source_ip = _norm_ip(m3.group(1))
            m4 = re.search(r"port\s+(\d+)", text)
            if m4:
                ev.port = int(m4.group(1))

        elif any(k in msg_lc for k in ("accepted password", "accepted publickey", "session opened")):
            ev.event_type = "authentication_success"
            ev.service = "ssh" if "ssh" in prog.lower() or "sshd" in text.lower() else "auth"
            m2 = re.search(r"for(?:\s+(?:invalid\s+)?user)?\s+([a-zA-Z0-9._-]+)", text, re.I)
            if m2:
                ev.username = m2.group(1)
            m3 = re.search(rf"from\s+({_IPADDR})", text)
            if m3:
                ev.source_ip = _norm_ip(m3.group(1))
            m4 = re.search(r"port\s+(\d+)", text)
            if m4:
                ev.port = int(m4.group(1))

        elif any(k in msg_lc for k in ("useradd", "new user", "new account", "account created")):
            ev.event_type = "account_created"
            m2 = re.search(r"(?:name=|user\s+|account\s+)([a-zA-Z0-9._-]+)", text, re.I)
            if m2:
                ev.username = m2.group(1)

        elif any(k in msg_lc for k in ("userdel", "deleted user", "account deleted", "delete user")):
            ev.event_type = "account_deleted"
            m2 = re.search(r"(?:name=|user\s+|account\s+)([a-zA-Z0-9._-]+)", text, re.I)
            if m2:
                ev.username = m2.group(1)

        elif "sudo" in prog.lower() or "sudo:" in msg_lc:
            ev.event_type = "sudo_command"
            m2 = re.search(r"(\S+)\s*:", text)
            if m2:
                ev.username = m2.group(1)

        elif "cron" in prog.lower():
            ev.event_type = "cron_event"

    # ── YYYY-MM-DD prefix style ───────────────────────────────────────────────

    def _parse_datetime_prefix(self, m, line: str, source: str, lineno: int) -> ParsedEvent:
        ts_str, rest = m.groups()
        ev = self._base_event(line, source, lineno, "generic_timestamped")
        ev.timestamp = _resolve_ts(ts_str)

        rest_lc = rest.lower()
        kv = self._extract_kv(rest)

        # Check Active Directory / Windows Security lines: EventID=4768 / 4769 / 4771 / 4776
        if "eventid=" in rest_lc or "eventcode=" in rest_lc:
            return self._parse_windows_security(line, source, lineno)

        # SSH / PAM auth format with datetime prefix
        if "sshd" in rest_lc or "failed password" in rest_lc or "accepted password" in rest_lc:
            self._enrich_auth_or_syslog(ev, rest, "sshd")
            return ev

        # Cloud events with datetime prefix
        if "event=consolelogin" in rest_lc or "source=aws" in rest_lc or "source=azure" in rest_lc:
            res_val = kv.get("result", kv.get("status", "")).lower()
            ev.service = kv.get("source", "cloud")
            ev.source_ip = kv.get("ip") or kv.get("src")
            ev.username = kv.get("user") or kv.get("username")
            ev_name = kv.get("event", "").lower()

            if ev_name == "consolelogin" or ev_name == "signin":
                ev.event_type = (
                    "authentication_failure" if res_val in ("failure", "failed")
                    else "authentication_success" if res_val in ("success", "succeeded")
                    else "cloud_auth_event"
                )
            elif "createuser" in ev_name:
                ev.event_type = "cloud_account_created"
            elif "putuserpolicy" in ev_name or "attachrolepolicy" in ev_name:
                ev.event_type = "cloud_privilege_change"
            elif "createaccesskey" in ev_name:
                ev.event_type = "cloud_persistence"
            else:
                ev.event_type = f"cloud_{ev_name}"

            ev.extra.update(kv)
            return ev

        # Account creation / deletion
        if "account_created" in rest_lc or "new user" in rest_lc:
            ev.event_type = "account_created"
            ev.username = kv.get("username") or kv.get("user")
            return ev
        if "account_deleted" in rest_lc or "deleted user" in rest_lc:
            ev.event_type = "account_deleted"
            ev.username = kv.get("username") or kv.get("user")
            return ev

        # Apache or web request
        if kv.get("service", "").lower() in ("apache", "nginx", "http") or "request=" in rest:
            ev.event_type = "http_request"
            ev.service = kv.get("service", "apache")
            ev.source_ip = kv.get("src") or kv.get("source_ip") or kv.get("ip")
            ev.extra["request"] = kv.get("request", "")
            ev.extra["http_status"] = int(kv["status"]) if kv.get("status", "").isdigit() else None
            return ev

        # DNS query
        if "SRC=" in rest and "QUERY=" in rest:
            m3 = re.search(r"SRC=([0-9A-Fa-f:.]+)\s+QUERY=(\S+)\s+TYPE=(\S+)", rest)
            if m3:
                ev.event_type = "dns_query"
                ev.service = "dns"
                ev.source_ip = m3.group(1)
                ev.extra["domain"] = m3.group(2)
                ev.extra["record_type"] = m3.group(3)
                return ev

        # Firewall
        if "SRC=" in rest and ("DST=" in rest or "DPT=" in rest):
            return self._merge_firewall(ev, rest)

        # Fallback to key-value extraction
        ev.username  = kv.get("user") or kv.get("username") or ev.username
        ev.source_ip = kv.get("src") or kv.get("source_ip") or kv.get("ip") or ev.source_ip
        ev.service   = kv.get("service") or ev.service
        ev.extra.update(kv)
        return ev

    # ── Windows / Active Directory Security ───────────────────────────────────

    def _parse_windows_security(self, line: str, source: str, lineno: int) -> ParsedEvent:
        kv = self._extract_kv(line)
        ev = self._base_event(line, source, lineno, "windows_security")
        ev.service = "windows_security"

        # Timestamp
        m_ts = re.match(r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})", line.strip())
        if m_ts:
            ev.timestamp = _resolve_ts(m_ts.group(1))

        # Event ID
        ec = kv.get("eventid") or kv.get("eventcode")
        if not ec:
            m_eid = re.search(r"(?:EventID|EventCode)=(\d+)", line, re.I)
            if m_eid:
                ec = m_eid.group(1)

        ev.extra["event_id"] = ec
        ev.extra["event_code"] = ec

        # Hostname & User
        ev.hostname = kv.get("computer") or kv.get("workstationname") or kv.get("host")
        ev.username = (kv.get("user") or kv.get("username") or kv.get("targetusername")
                       or kv.get("subjectusername") or kv.get("accountname"))
        if not ev.username:
            m_user = re.search(r"User=([^\s]+)", line)
            if m_user:
                ev.username = m_user.group(1)

        # Source IP
        ev.source_ip = (kv.get("sourceip") or kv.get("ipaddress") or kv.get("sourcenetworkaddress") or kv.get("src")
                        or kv.get("ip") or kv.get("clientip"))
        if not ev.source_ip:
            m_ip = re.search(r"SourceIP=([0-9A-Fa-f:.]+)", line)
            if m_ip:
                ev.source_ip = m_ip.group(1)

        ev.extra.update(kv)

        # Security Event Classification
        if ec in ("4625", "4771"):
            ev.event_type = "authentication_failure"
            if ec == "4771":
                ev.service = "active_directory"
                ev.extra["kerberos_preauth_failed"] = True
        elif ec in ("4624",):
            ev.event_type = "authentication_success"
        elif ec in ("4720",):
            ev.event_type = "account_created"
        elif ec in ("4726",):
            ev.event_type = "account_deleted"
        elif ec in ("4728", "4732", "4756"):
            ev.event_type = "group_membership_change"
        elif ec in ("4698", "4702"):
            ev.event_type = "scheduled_task"
        elif ec in ("1102", "517"):
            ev.event_type = "event_log_cleared"
        elif ec in ("4769",):
            ev.service = "active_directory"
            ev.event_type = "kerberos_ticket_request"
        elif ec in ("4768",):
            ev.service = "active_directory"
            ev.event_type = "kerberos_preauth"
        elif ec in ("4776",):
            ev.service = "active_directory"
            ev.event_type = "ntlm_auth"
        elif ec in ("4648",):
            ev.event_type = "explicit_cred_logon"

        return ev

    # ── Sysmon text ───────────────────────────────────────────────────────────

    def _parse_sysmon_text(self, line: str, source: str, lineno: int) -> ParsedEvent:
        kv = self._extract_kv(line)
        ev = self._base_event(line, source, lineno, "sysmon")
        ev.service  = "sysmon"
        ev.hostname = kv.get("computer") or kv.get("hostname")
        eid = kv.get("eventid", "")
        ev.extra["event_id"]    = eid
        ev.extra["image"]       = kv.get("image", "")
        ev.extra["commandline"] = kv.get("commandline", "")
        event_map = {
            "1": "process_creation", "3": "network_connection",
            "11": "file_created", "12": "registry_event",
            "22": "dns_event",
        }
        ev.event_type = event_map.get(eid, f"sysmon_{eid}")
        ev.username = kv.get("user") or kv.get("username")
        ts_val = kv.get("utctime") or kv.get("timestamp")
        if ts_val:
            ev.timestamp = _resolve_ts(ts_val)
        else:
            m_ts = re.match(r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})", line.strip())
            if m_ts:
                ev.timestamp = _resolve_ts(m_ts.group(1))
        return ev

    # ── Apache Error / Custom ─────────────────────────────────────────────────

    def _parse_apache_error_or_custom(self, line: str, source: str, lineno: int) -> ParsedEvent:
        ev = self._base_event(line, source, lineno, "apache_error")
        ev.service = "apache"

        # Timestamp: [Fri Oct 23 10:00:01.000000 2026]
        m_ts = re.search(r"^\[\w{3}\s+(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+(\d{4})\]", line)
        if m_ts:
            ev.timestamp = _safe_strptime(f"{m_ts.group(1)} {m_ts.group(2)}", "%b %d %H:%M:%S %Y")

        # Client IP: [client 10.10.10.5]
        m_ip = re.search(r"\[client\s+(\[[0-9A-Fa-f:.]+\](?::\d+)?|[^\]\s]+)\]\s+(.*)", line)
        if m_ip:
            ev.source_ip = _client_token_to_ip(m_ip.group(1))
            msg = m_ip.group(2).strip()
            ev.extra["msg"] = msg
            ev.extra["request"] = msg
            ev.event_type = "apache_request"
        else:
            ev.extra["msg"] = line.strip()

        return ev

    # ── Apache Combined Access ────────────────────────────────────────────────

    _CLF_RE = re.compile(
        r'(?P<ip>' + _IPADDR + r')\s+\S+\s+(?P<user>\S+)\s+'
        r'\[(?P<date>[^\]]{1,64})\]\s+"(?P<req>[^"]{0,4096})"\s+(?P<status>\d{3})'
        r'(?:\s+(?P<size>\S+))?(?:\s+"(?P<ref>[^"]{0,2048})"\s+"(?P<ua>[^"]{0,1024})")?'
    )

    def _parse_apache(self, line: str, source: str, lineno: int) -> ParsedEvent:
        ev = self._base_event(line, source, lineno, "http_request")
        ev.service = "apache"
        m = self._CLF_RE.match(line)
        if m:
            ev.source_ip = _norm_ip(m.group("ip"))
            ev.username = None if m.group("user") == "-" else m.group("user")
            ev.timestamp = _clf_ts(m.group("date"))
            parts = m.group("req").split()
            ev.extra["http_method"]    = parts[0] if parts else ""
            ev.extra["request"]        = parts[1] if len(parts) > 1 else m.group("req")
            ev.extra["request_path"]   = parts[1] if len(parts) > 1 else ""
            ev.extra["http_status"]    = int(m.group("status"))
            if m.group("ua"):
                ev.extra["user_agent"] = m.group("ua")
            if m.group("ref") and m.group("ref") != "-":
                ev.extra["referer"] = m.group("ref")
        return ev

    # ── Snort fast alert ─────────────────────────────────────────────────────
    _SNORT_FAST_RE = re.compile(
        r"^(?P<ts>\d{2}/\d{2}/\d{4}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+"
        r"\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+(?P<sig>.+?)\s+\[\*\*\]\s+"
        r"\[Classification:\s*(?P<class>[^\]]+)\]\s+\[Priority:\s*(?P<prio>\d+)\]\s+"
        r"\{(?P<proto>\w+)\}\s+(?P<src>\S+)\s+->\s+(?P<dst>\S+)"
    )

    def _parse_snort_fast(self, line: str, source: str, lineno: int) -> Optional[ParsedEvent]:
        m = self._SNORT_FAST_RE.match(line.strip())
        if not m:
            return None
        ev = self._base_event(line, source, lineno, "ids_alert")
        ev.service = "snort"
        ev.timestamp = _safe_strptime(m.group("ts"), "%m/%d/%Y-%H:%M:%S.%f")
        ev.extra.update({
            "sid": m.group("sid"),
            "signature": m.group("sig").strip(),
            "classification": m.group("class").strip(),
            "priority": int(m.group("prio")),
            "protocol": m.group("proto"),
        })
        def _endpoint(token: str) -> Tuple[Optional[str], Optional[str]]:
            ip, _, port = token.rpartition(":")
            return _norm_ip(ip), (port if port.isdigit() else None)
        ev.source_ip, src_port = _endpoint(m.group("src"))
        ev.dest_ip, dst_port = _endpoint(m.group("dst"))
        if src_port:
            ev.extra["src_port"] = int(src_port)
        if dst_port:
            ev.extra["dst_port"] = int(dst_port)
        return ev

    # ── Custom multiline IDS/IPS EVENT # block ───────────────────────────────

    def _flush_event_block(self, block, source, start, events, stats) -> None:
        """Emit one accumulated block, honouring the same global event budget."""
        if self._max_events is not None and len(events) >= self._max_events:
            stats.limit_reached = True
            stats.events_skipped += 1
            return
        ev = self._parse_event_block(block, source, start)
        if ev is not None:
            stats.multiline_records += 1
            self._store(ev, events, stats)

    @staticmethod
    def _event_block_fields(text: str) -> dict:
        """Split a ``Key: value | Key: value`` detail line into a field dict."""
        fields = {}
        for segment in re.split(r"\s*\|\s*", text.strip()):
            m = _EVENT_PIPE_KV_RE.match(segment)
            if m:
                fields[m.group(1).strip()] = m.group(2).strip()
        return fields

    @staticmethod
    def _event_endpoint(text: str):
        """Parse ``IP:port [(host)] [geo]`` into (ip, port, host, geo)."""
        m = _EVENT_ENDPOINT_RE.match(text.strip())
        if not m:
            return _norm_ip(text.strip()), None, None, None
        return _norm_ip(m.group("ip")), int(m.group("port")), m.group("host"), m.group("geo")

    def _parse_event_block(self, block, source: str, start: int) -> Optional[ParsedEvent]:
        """Map a multiline IDS/IPS ``EVENT #`` block to one canonical event.

        Every value is taken from the block itself. Unknown fields are preserved in
        ``extra['block_fields']``; the complete original text stays in ``raw``.
        """
        if not block:
            return None
        raw_lines = [ln for _, ln in block]
        header = raw_lines[0].strip()
        m = _EVENT_BLOCK_HEADER_RE.match(header)
        if not m:                      # defensive: never silently drop a captured block
            return self._base_event("\n".join(raw_lines), source, start, "ids_alert")
        raw_ts = m.group("ts").strip()
        ts = (_safe_strptime(raw_ts, "%Y-%m-%d %H:%M:%S.%f")
              or _safe_strptime(raw_ts, "%Y-%m-%d %H:%M:%S"))
        ev = self._base_event("\n".join(raw_lines), source, start, "ids_alert")
        ev.timestamp = ts
        ev.service = "ids_event_block"
        ev.extra.update({
            "event_id": m.group("id"),
            "parser": "ids_event_block",
            "multiline": True,
            "source_lines": len(block),
            "raw_timestamp": raw_ts,
        })
        ev.norm.update({
            "original_timestamp": raw_ts,
            "timestamp_status": "parsed" if ts else "unknown",
            "timestamp_precision": ("microsecond" if (ts and ts.microsecond)
                                    else ("second" if ts else "none")),
            "parser": "ids_event_block",
        })

        seen: dict = {}
        for _, ln in block[1:]:
            text = ln.strip()
            if not text or set(text) <= set("═─ \t"):
                continue                       # box-drawing separators
            fields = self._event_block_fields(text)
            if fields:
                seen.update(fields)
                k = {key.lower(): val for key, val in fields.items()}
            else:
                k = {}
            if "sensor" in k:
                ev.hostname = k["sensor"]
                ev.extra["sensor"] = k["sensor"]
            if "interface" in k:
                ev.extra["interface"] = k["interface"]
            if "action" in k:
                ev.extra["action"] = k["action"]
                ev.norm["action"] = k["action"]
            if "rule sid" in k:
                ev.extra["sid"] = k["rule sid"]
            if "rev" in k:
                ev.extra["rev"] = k["rev"]
            if "gid" in k:
                ev.extra["gid"] = k["gid"]
            if "alert" in k:
                ev.extra["signature"] = k["alert"]
                ev.norm["signature"] = k["alert"]
            if "classification" in k:
                ev.extra["classification"] = k["classification"]
            if "category" in k:
                ev.extra["category"] = k["category"]
            if "severity" in k:
                label = k["severity"]
                ev.extra["severity_label"] = label
                # Evidence-preserving numeric alias so existing IDS detections that
                # expect Suricata-style numeric severity keep working.
                ev.extra["severity"] = {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 2,
                                        "LOW": 3, "INFO": 4}.get(label.upper(), 2)
                ev.norm["severity"] = label
            if "priority" in k:
                ev.extra["priority"] = k["priority"]
            if "mitre att&ck" in k:
                ev.extra["mitre_tactic"] = k["mitre att&ck"]
            if "source" in k:
                ip, port, host, geo = self._event_endpoint(k["source"])
                ev.source_ip = ip
                if port is not None:
                    ev.extra["src_port"] = port
                if host:
                    ev.extra["src_host"] = host
                if geo:
                    ev.extra["src_geo"] = geo
            if "destination" in k:
                ip, port, host, geo = self._event_endpoint(k["destination"])
                ev.dest_ip = ip
                if port is not None:
                    ev.port = port
                    ev.extra["dst_port"] = port
                if host:
                    ev.extra["dest_hostname"] = host
                if geo:
                    ev.extra["dest_geo"] = geo
            if "protocol" in k:
                ev.extra["proto"] = k["protocol"]
            if "service" in k:
                ev.extra["service"] = k["service"]
            if "direction" in k:
                ev.extra["direction"] = k["direction"]
            if "packets" in k:
                ev.extra["packets"] = k["packets"]
            if "bytes" in k:
                ev.extra["bytes"] = k["bytes"]
            if "flow duration" in k:
                ev.extra["flow_duration"] = k["flow duration"]
            if "session id" in k:
                ev.extra["session_id"] = k["session id"]
            if "flow id" in k:
                ev.extra["flow_id"] = k["flow id"]
            if "payload" in k:
                ev.extra["payload"] = k["payload"]
            if "cve" in k:
                ev.extra["cve"] = k["cve"]
        ev.extra["block_fields"] = seen
        return ev

    # ── Squid / native proxy access ──────────────────────────────────────────
    # 1785243987.046  268 21.181.41.9 TCP_MISS/500 1897 GET http://host/path?x=1 - HIER_DIRECT/host text/html "UA"
    _SQUID_RE = re.compile(
        r"^(?P<ts>\d{10}\.\d{1,6})\s+(?P<elapsed>\d+)\s+(?P<ip>\S+)\s+"
        r"(?P<status>(?:[A-Z_]+/)?\d{3})\s+(?P<bytes>\d+)\s+"
        r"(?P<method>[A-Z]+)\s+(?P<url>.+?)\s+(?P<ident>\S+)\s+"
        r"(?P<hier>\S+)\s+(?P<mime>\S+)(?:\s+\"(?P<ua>[^\"]*)\")?\s*$"
    )

    def _parse_squid(self, line: str, source: str, lineno: int) -> Optional[ParsedEvent]:
        m = self._SQUID_RE.match(line.strip())
        if not m:
            return None
        ev = self._base_event(line, source, lineno, "http_request")
        ev.service = "squid"
        ev.timestamp = _numeric_ts(m.group("ts"))
        ev.source_ip = _norm_ip(m.group("ip"))
        url = m.group("url").strip()
        status = m.group("status").rsplit("/", 1)[-1]
        ev.extra.update({
            "http_method": m.group("method"),
            "request": url,
            "request_path": url.split()[0] if url else "",
            "http_status": int(status),
            "bytes_sent": int(m.group("bytes")),
            "proxy_hierarchy": m.group("hier"),
            "mime_type": m.group("mime"),
        })
        if m.group("ua"):
            ev.extra["user_agent"] = m.group("ua")
        ident = m.group("ident")
        if ident and ident != "-":
            ev.username = ident
        return ev

    # ── Nginx ─────────────────────────────────────────────────────────────────

    def _parse_nginx(self, line: str, source: str, lineno: int) -> ParsedEvent:
        ev = self._base_event(line, source, lineno, "http_request")
        ev.service = "nginx"

        m_ts = re.match(r"(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})", line)
        if m_ts:
            ev.timestamp = _safe_strptime(m_ts.group(1), "%Y/%m/%d %H:%M:%S")
        # real nginx error format: ..., client: 203.0.113.9, server: x, request: "GET /path HTTP/1.1", host: "x"
        m_client = re.search(r"client:\s*([^,\s]+)", line)
        m_req = re.search(r'request:\s*"(\w+)\s+(\S+)', line)
        if m_client:
            ev.source_ip = _client_token_to_ip(m_client.group(1))
        if m_req:
            ev.extra["http_method"] = m_req.group(1)
            ev.extra["request_path"] = m_req.group(2)
            ev.extra["request"] = m_req.group(2)
        # legacy/custom format: [lvl] <ip> <METHOD> <rest>
        m = re.match(
            r"(?P<date>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\s+\[(?P<lvl>\w+)\]\s+"
            r"(?P<ip>" + _IPv4 + r")\s+(?P<method>\w+)\s+(?P<rest>.+)",
            line,
        )
        if m:
            ev.source_ip = m.group("ip")
            ev.extra["http_method"] = m.group("method")
            ev.extra["msg"] = m.group("rest")
            ev.extra["request"] = m.group("rest")
        return ev

    # ── IIS ──────────────────────────────────────────────────────────────────

    def _parse_iis(self, line: str, source: str, lineno: int) -> ParsedEvent:
        ev = self._base_event(line, source, lineno, "http_request")
        ev.service = "iis"
        cols = line.split()
        try:
            ev.timestamp = _safe_strptime(cols[0] + " " + cols[1], "%Y-%m-%d %H:%M:%S")
            if len(cols) >= 11:
                ev.extra["http_method"]  = cols[3]
                ev.extra["request_path"] = cols[4]
                ev.extra["request"]      = cols[4]
                ev.port   = int(cols[6]) if cols[6].isdigit() else None
                ev.username = None if cols[7] == "-" else cols[7]
                ev.source_ip = None if cols[8] == "-" else cols[8]
                ev.extra["http_status"] = int(cols[10]) if cols[10].isdigit() else None
        except (IndexError, ValueError):
            pass
        return ev

    # ── DNS ───────────────────────────────────────────────────────────────────

    def _parse_dns(self, m, line: str, source: str, lineno: int) -> ParsedEvent:
        ev = self._base_event(line, source, lineno, "dns_query")
        ev.service = "dns"
        ev.source_ip = m.group(1)
        ev.extra["domain"] = m.group(2)
        ev.extra["query"] = m.group(2)
        ev.extra["record_type"] = m.group(3)

        ts_m = re.match(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})", line)
        if ts_m:
            ev.timestamp = _resolve_ts(ts_m.group(1))
        return ev

    # ── Firewall ──────────────────────────────────────────────────────────────

    def _parse_firewall(self, line: str, source: str, lineno: int) -> ParsedEvent:
        ev = self._base_event(line, source, lineno, "firewall_connection")
        ev.service = "firewall"
        return self._merge_firewall(ev, line)

    def _merge_firewall(self, ev: ParsedEvent, text: str) -> ParsedEvent:
        kv = self._extract_kv(text)
        ev.source_ip = kv.get("src") or kv.get("source_ip")
        ev.dest_ip   = kv.get("dst") or kv.get("dest_ip")

        # Port extraction: support DPT= or PORT=
        p_val = kv.get("dpt") or kv.get("port") or kv.get("dstport")
        if p_val and str(p_val).isdigit():
            ev.port = int(p_val)
        else:
            m_port = re.search(r"DPT=(\d+)", text)
            if m_port:
                ev.port = int(m_port.group(1))

        ev.extra["proto"]  = kv.get("proto", "")
        ev.extra["action"] = kv.get("action", kv.get("decision", ""))

        ts_m = re.match(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})", text)
        if ts_m:
            ev.timestamp = _resolve_ts(ts_m.group(1))

        ev.event_type = "firewall_connection"
        ev.extra.update(kv)
        return ev

    def _parse_new_formats(self, line: str, stripped: str, source: str, lineno: int):
        """Return an event / list of events / None. None means 'not one of the 2.3.0 formats'."""
        ts_fn = self._ts_fn
        rec = None
        if stripped.startswith("<") and re.match(r"^<\d{1,3}>\d\s", stripped):
            r5 = linefmt.parse_rfc5424(stripped)
            if r5:
                host, app, pid, msg = r5["host"], r5["app"], r5["pid"], r5["msg"]
                ts = r5["ts"]
                prefix = ts.strftime("%b %d %H:%M:%S") if ts else "Jan  1 00:00:00"
                synth = f"{prefix} {host} {app}" + (f"[{pid}]" if pid not in ("-", "") else "") + f": {msg}"
                ev = self._parse_line(synth, source, lineno)
                if isinstance(ev, ParsedEvent):
                    if ts:
                        ev.timestamp = ts
                    ev.raw = stripped
                    ev.hostname = ev.hostname or host
                    ev.norm["raw_format"] = "syslog_rfc5424"
                    return ev
            return None
        if self._mysql_active and not stripped.startswith("#"):
            self._mysql_active = False
            return self._rec_to_event(self._mysql.statement(stripped), line, source, lineno)
        if self._zeek_fields and "\t" in line:
            rec = linefmt.parse_zeek(line, self._zeek_fields, self._zeek_path)
        elif self._vpc_fields is not None:
            rec = linefmt.parse_vpc(stripped, self._vpc_fields)
        elif stripped.startswith("type=") and "msg=audit(" in stripped:
            rec = linefmt.parse_auditd(stripped)
        elif "CEF:" in line or "LEEF:" in line:
            rec = linefmt.parse_cef_leef(line, ts_fn)
        elif "%ASA-" in line:
            rec = linefmt.parse_asa(line, ts_fn)
        elif "[**]" in line:
            rec = linefmt.parse_snort(line, ts_fn)
        elif "RT_FLOW" in line:
            rec = linefmt.parse_juniper_srx(line, ts_fn)
        elif " ASM:" in line and "ip_client=" in line:
            rec = linefmt.parse_f5_asm(line, ts_fn)
        elif "haproxy[" in line:
            rec = linefmt.parse_haproxy(line, ts_fn)
        elif "devname=" in line and "logid=" in line:
            rec = linefmt.parse_fortigate(line, self._extract_kv(line), ts_fn)
        elif re.match(r"^[0-9a-f]{32,64}\s+\S+\s+\[", stripped):
            rec = linefmt.parse_s3_access(stripped)
        elif re.match(r"^(?:https?|h2|grpcs?|wss?)\s+\d{4}-\d{2}-\d{2}T", stripped):
            rec = linefmt.parse_alb(stripped)
        elif re.search(r",(?:TRAFFIC|THREAT|AUTHENTICATION|SYSTEM|GLOBALPROTECT|URL),", line[:200]):
            rec = linefmt.parse_panos(line, ts_fn)
        if rec is None:
            return None
        return self._rec_to_event(rec, line, source, lineno)

    # ── Key=Value ─────────────────────────────────────────────────────────────

    _KV_RE = re.compile(
        r'(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]{0,63})=(?:"([^"\n]{0,2048})"|(\S{1,2048}))'
    )

    def _extract_kv(self, line: str) -> Dict[str, str]:
        """key=value / key="quoted value" pairs. Linear time: bounded key/value lengths and
        a look-behind so a scan never restarts inside a word."""
        kv: Dict[str, str] = {}
        for m in self._KV_RE.finditer(line[: self.max_line_length]):
            kv[m.group(1).lower()] = m.group(2) if m.group(2) is not None else m.group(3)
        return kv

    def _parse_kv(self, kv: Dict, line: str, source: str, lineno: int) -> ParsedEvent:
        ev = self._base_event(line, source, lineno, "kv_event")
        ev.source_ip = kv.get("src") or kv.get("source_ip") or kv.get("ip")
        ev.dest_ip   = kv.get("dst") or kv.get("dest_ip")
        ev.username  = kv.get("user") or kv.get("username")
        ev.hostname  = kv.get("hostname") or kv.get("computer")
        ev.service   = kv.get("service")
        ts_val = kv.get("timestamp") or kv.get("time")
        if ts_val:
            ev.timestamp = _resolve_ts(ts_val)
        ev.extra.update(kv)

        svc = (ev.service or "").lower()
        req = kv.get("request") or kv.get("uri") or ""
        if svc in ("apache", "nginx", "iis", "http") or req:
            ev.event_type = "http_request"
            ev.extra["request"] = req
        elif svc == "dns" and kv.get("query"):
            ev.event_type = "dns_query"
            ev.extra["domain"] = kv["query"]
        elif svc == "firewall":
            ev.event_type = "firewall_connection"
        return ev

    # ── CSV Row ───────────────────────────────────────────────────────────────

    def _parse_csv_row(self, row: Dict, source: str, lineno: int) -> Optional[ParsedEvent]:
        pg = linefmt.parse_postgres_csv_row(row)
        if pg:
            return self._rec_to_event(pg, ",".join(str(v) for v in row.values())[: self.max_line_length], source, lineno)
        raw = str(row)
        if row.get("ip_address") and row.get("path") and (row.get("http_method") or row.get("status_code")):
            url = row.get("path") or ""
            return self._rec_to_event(linefmt._rec(
                "http_request", ",".join(str(v) for v in row.values())[: self.max_line_length],
                ts=linefmt.parse_any_ts(row.get("timestamp")), src=row.get("ip_address"),
                user=row.get("user_principal_name") or row.get("user") or None, service="web-csv",
                extra={"request": url, "http_method": row.get("http_method", ""), "http_status": linefmt._int(row.get("status_code")),
                       "user_agent": row.get("user_agent", "")},
                norm={"http_method": row.get("http_method"), "http_url": url, "user_agent": row.get("user_agent")}, fmt="web_csv"),
                raw, source, lineno)
        if row.get("email") and row.get("signup_date") is not None and "created_at" in row:
            return self._rec_to_event(linefmt._rec(
                "signup_event", ",".join(str(v or "") for v in row.values())[: self.max_line_length],
                ts=linefmt.parse_any_ts((row.get("created_at") or "")[:26]), user=row.get("email"), service="signup-export",
                extra={"login_count": row.get("login_count"), "signup_date": row.get("signup_date"),
                       "last_login_at": row.get("last_login_at")}, norm={"action": "signup"}, fmt="signup_csv"),
                raw, source, lineno)
        ev = self._base_event(raw, source, lineno, "csv_event")
        ev.timestamp = _resolve_ts(
            row.get("timestamp") or row.get("time") or row.get("date")
        )
        ev.source_ip = row.get("src_ip") or row.get("source_ip") or row.get("ip")
        ev.dest_ip   = row.get("dst_ip") or row.get("dest_ip")
        ev.username  = row.get("user") or row.get("username")
        ev.hostname  = row.get("hostname") or row.get("host")
        ev.service   = row.get("service") or row.get("source")
        ev.extra.update(row)
        return ev

    # ── Base Event Factory ─────────────────────────────────────────────────────

    def _base_event(
        self, line: str, source: str, lineno: int, event_type: str
    ) -> ParsedEvent:
        import hashlib
        event_id = "EVT-" + hashlib.sha256(
            f"{source}:{lineno}:{line[:64]}".encode()
        ).hexdigest()[:12].upper()
        return ParsedEvent(
            event_id=event_id,
            source_file=source,
            line_number=lineno,
            raw=line.strip(),
            event_type=event_type,
        )


# ─── File Discovery ───────────────────────────────────────────────────────────

def discover_files(path: str, recursive: bool = True) -> List[str]:
    """Return all supported log files under path."""
    p = Path(path)
    if p.is_file():
        return [str(p)]

    pattern = "**/*" if recursive else "*"
    found = []
    for f in sorted(p.glob(pattern)):
        if f.is_file() and f.suffix.lower() in SUPPORTED_EXT:
            found.append(str(f))
    return found


def ingest_path(
    path: str,
    recursive: bool = True,
    progress_cb=None,
    max_events: Optional[int] = None,
    sink=None,
) -> Tuple[List[ParsedEvent], IngestionStats]:
    """
    Discover and parse all supported files under path.
    progress_cb(idx, total, filename, stats) called per file.
    """
    files = discover_files(path, recursive=recursive)
    parser = LogParser()
    all_events = sink if sink is not None else []
    agg = IngestionStats()

    for idx, fp in enumerate(files, start=1):
        remaining = None if max_events is None else max(0, max_events - len(all_events))
        if remaining == 0:
            fstats = FileStats(path=fp, ok=True, limit_reached=True, skipped_by_limit=True,
                               note="event budget exhausted; file not parsed")
            events = []
        else:
            events, fstats = parser.parse_file(fp, max_events=remaining, sink=sink)
        if sink is None:
            all_events.extend(events)
        agg.files.append(fstats)
        if progress_cb:
            progress_cb(idx, len(files), fp, fstats)

    return all_events, agg
