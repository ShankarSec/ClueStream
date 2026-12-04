"""Offline plumbing shared by the cross-SIEM export adapters.

Every vendor adapter accepts a vendor-shaped JSON (single object, array or
NDJSON) or CSV export and produces one compact JSON object per line in the
record shape consumed by :mod:`cluestream.ingestion`.

Design constraints, deliberately kept simple and auditable:

* standard library only -- ``json``, ``csv`` and ``pathlib`` (plus typing);
* strictly offline -- no sockets, no subprocesses, no dynamic evaluation;
* bounded work -- a 64 MB input cap and a 100k record cap, plus a per-record
  ``raw`` cap so one huge line cannot blow up the output;
* lossless mapping -- every original vendor field is retained under ``extra``
  even when it is also mapped to a normalized field.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

# Hard limits.  ``None`` defaults below are resolved at call time so tests and
# operators can lower them with a simple monkeypatch.
MAX_INPUT_BYTES = 64 * 1024 * 1024      # 64 MB input file cap
MAX_RECORDS = 100_000                   # 100k output records cap
MAX_RAW_CHARS = 65_536                  # per-record `raw` string cap
MAX_VALUE_CHARS = 4_096                 # per-field normalized value cap

# Keys that sometimes wrap the real record array in a JSON export.  "data" is
# intentionally absent: vendors such as Wazuh use it for a real event field.
_CONTAINER_KEYS = (
    "Records", "records", "events", "Events", "results", "Results",
    "items", "entries", "findings", "Findings", "value", "values",
    "rows", "Rows", "logs", "hits", "documents",
)

_GENERIC_EVENT_TYPES = frozenset(
    {"alert", "dns", "http", "tls", "flow", "event", "events", "unknown", "json_event"}
)


# ── small value helpers ────────────────────────────────────────────────────────

def _compact(value: Any) -> str:
    """Stable compact JSON text, never raising on odd values."""
    try:
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)
    except (TypeError, ValueError, RecursionError):
        return json.dumps(str(value), separators=(",", ":"), ensure_ascii=False)


def _get(record: Mapping, key: str) -> Any:
    """Defensive dotted-path lookup (``source.ip``, ``rule.level``, ...)."""
    cur: Any = record
    for part in key.split("."):
        if isinstance(cur, Mapping):
            cur = cur.get(part)
        elif isinstance(cur, (list, tuple)) and part.lstrip("-").isdigit():
            idx = int(part)
            cur = cur[idx] if -len(cur) <= idx < len(cur) else None
        else:
            return None
        if cur is None:
            return None
    return cur


def _first(record: Mapping, keys: Sequence[str]) -> Any:
    """First non-empty value among ``keys``; keeps flat and nested variants."""
    for key in keys:
        value = _get(record, key)
        if value not in (None, "", [], {}):
            return value
    return None


def _text(value: Any) -> str:
    """Bounded string form used for normalized text fields."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value.strip()[:MAX_VALUE_CHARS]
    if isinstance(value, (int, float)):
        return str(value)[:MAX_VALUE_CHARS]
    if isinstance(value, (list, dict, tuple)):
        return _compact(value)[:MAX_VALUE_CHARS]
    return str(value).strip()[:MAX_VALUE_CHARS]


def _event_type(value: Any, vendor: str) -> str:
    """Canonical-ish, bounded event type with a vendor fallback."""
    text = _text(value).lower()
    for old in (" ", "/", ":", "-", "|"):
        text = text.replace(old, "_")
    text = "".join(ch for ch in text if ch.isalnum() or ch in "_.")[:80]
    if not text or text in _GENERIC_EVENT_TYPES:
        return f"{vendor}_event"
    return text


# ── input parsing ──────────────────────────────────────────────────────────────

def _delimiter(header_line: str) -> str:
    counts = {sep: header_line.count(sep) for sep in (",", ";", "\t")}
    best = max(counts, key=counts.get)
    return best if counts[best] else ","


def _looks_like_csv(text: str) -> bool:
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped[0] in "[{":
            return False
        return any(sep in stripped for sep in (",", ";", "\t"))
    return False


def _document_records(doc: Any, depth: int = 0) -> List[Any]:
    """Unwrap common JSON containers without swallowing real vendor fields."""
    if isinstance(doc, list):
        out: List[Any] = []
        for item in doc:
            if isinstance(item, (list, dict)) and depth < 3:
                out.extend(_document_records(item, depth + 1))
            else:
                out.append(item)
        return out
    if isinstance(doc, Mapping) and depth < 3:
        for key in _CONTAINER_KEYS:
            value = doc.get(key)
            if isinstance(value, list) and (not value or all(isinstance(x, dict) for x in value[:5])):
                out = []
                for item in value:
                    if isinstance(item, (list, dict)):
                        out.extend(_document_records(item, depth + 1))
                    else:
                        out.append(item)
                return out
    return [doc]


def _parse_ndjson(text: str, add: Callable[[Any, int], None]) -> Tuple[int, int]:
    skipped = errors = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, ValueError, RecursionError):
            skipped += 1
            errors += 1
            continue
        if isinstance(obj, dict):
            add(obj, lineno)
        elif isinstance(obj, list):
            for item in obj:
                add(item, lineno)
        else:
            skipped += 1
    return skipped, errors


def _parse_csv(text: str, add: Callable[[Any, int], None]) -> Tuple[int, int]:
    lines = text.splitlines()
    if not lines:
        return 0, 0
    delimiter = _delimiter(lines[0])
    try:
        rows = list(csv.reader(lines, delimiter=delimiter))
    except csv.Error:
        rows = [line.split(delimiter) for line in lines]
    if not rows:
        return 0, 0
    header = [cell.strip().lstrip("\ufeff") for cell in rows[0]]
    skipped = errors = 0
    for lineno, row in enumerate(rows[1:], start=2):
        if not row or not any(cell.strip() for cell in row):
            skipped += 1
            continue
        if len(row) != len(header):
            skipped += 1
            errors += 1
            continue
        add(dict(zip(header, row)), lineno)
    return skipped, errors


def load_records(source: Any, *, max_records: Optional[int] = None,
                 max_bytes: Optional[int] = None) -> Tuple[List[Tuple[int, Dict]], int, int]:
    """Read a bounded export into ``[(line_number, record_dict), ...]``.

    Returns ``(records, skipped, errors)``.  Malformed lines are both skipped
    and counted as errors; structurally valid but unusable rows are skipped.
    """
    limit_records = MAX_RECORDS if max_records is None else int(max_records)
    limit_bytes = MAX_INPUT_BYTES if max_bytes is None else int(max_bytes)
    path = Path(source)
    with path.open("rb") as fh:
        data = fh.read(max(limit_bytes, 0) + 1)
    if len(data) > limit_bytes:
        raise ValueError(
            f"input exceeds the {limit_bytes // (1024 * 1024)} MB adapter limit: {path}"
        )
    text = data.decode("utf-8-sig", errors="replace")

    records: List[Tuple[int, Dict]] = []
    skipped = errors = 0

    def add(item: Any, lineno: int) -> None:
        nonlocal skipped
        if not isinstance(item, dict):
            skipped += 1
        elif len(records) >= max(limit_records, 0):
            skipped += 1
        else:
            records.append((lineno, item))

    if not text.strip():
        return records, skipped, errors

    if path.suffix.lower() == ".csv":
        extra_skipped, extra_errors = _parse_csv(text, add)
        return records, skipped + extra_skipped, errors + extra_errors

    try:
        doc = json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError):
        if _looks_like_csv(text):
            extra_skipped, extra_errors = _parse_csv(text, add)
        else:
            extra_skipped, extra_errors = _parse_ndjson(text, add)
        return records, skipped + extra_skipped, errors + extra_errors

    for idx, item in enumerate(_document_records(doc), start=1):
        add(item, idx)
    return records, skipped, errors


# ── mapping / output ───────────────────────────────────────────────────────────

def normalize_record(record: Mapping, *, vendor: str,
                     aliases: Mapping[str, Sequence[str]]) -> Dict[str, Any]:
    """Map one raw vendor record into ClueStream's normalized record shape."""
    values = {name: _first(record, keys) for name, keys in aliases.items()}
    severity = values.get("severity")
    normalized: Dict[str, Any] = {
        "timestamp": _text(values.get("timestamp")),
        "source_ip": _text(values.get("source_ip")),
        "username": _text(values.get("username")),
        "hostname": _text(values.get("hostname")),
        "service": _text(values.get("service")) or vendor,
        "raw": _compact(record)[:MAX_RAW_CHARS],
        "event_type": _event_type(values.get("event_type"), vendor),
        "severity": severity if severity not in (None, "") else "unknown",
        # Shallow copy: *all* original fields survive, including unknown ones
        # and nested objects that are not part of the mapping table.
        "extra": dict(record),
    }
    for name in ("dest_ip", "port"):
        if values.get(name) not in (None, ""):
            normalized[name] = _text(values[name])
    # Keys honoured by the generic JSON handler in cluestream.ingestion.
    normalized["_cs_event_type"] = normalized["event_type"]
    normalized["_cs_service"] = normalized["service"]
    return normalized


def write_jsonl(destination: Any, records: Sequence[Mapping]) -> int:
    """Write one compact JSON object per line; returns the number written."""
    path = Path(destination)
    if path.parent != Path("."):
        path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for record in records:
            fh.write(_compact(record))
            fh.write("\n")
    return len(records)


def normalize_file(source: Any, destination: Any, *, vendor: str,
                   mapper: Callable[[Mapping], Dict],
                   max_records: Optional[int] = None,
                   max_bytes: Optional[int] = None) -> Dict[str, int]:
    """Parse, map and write an export; return ``events``/``skipped``/``errors``."""
    source_records, skipped, errors = load_records(
        source, max_records=max_records, max_bytes=max_bytes
    )
    mapped: List[Dict] = []
    for _lineno, record in source_records:
        try:
            mapped.append(mapper(record))
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
            skipped += 1
            errors += 1
    write_jsonl(destination, mapped)
    return {"events": len(mapped), "skipped": skipped, "errors": errors}


def __getattr__(name: str) -> Any:
    """Convenience re-exports without an import cycle at package import time."""
    if name in ("ADAPTERS", "adapt_file", "supported_vendors"):
        from . import registry
        return getattr(registry, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "MAX_INPUT_BYTES", "MAX_RECORDS", "MAX_RAW_CHARS", "MAX_VALUE_CHARS",
    "load_records", "normalize_record", "normalize_file", "write_jsonl",
    "ADAPTERS", "adapt_file", "supported_vendors",
]
