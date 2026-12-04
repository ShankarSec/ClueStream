"""Helpers shared by all report writers."""
from __future__ import annotations

import os
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from ..core.constants import IOC_CATEGORIES


# ─── Template Loading ─────────────────────────────────────────────────────────

def _template(name: str) -> str:
    """Read a static template (CSS) shipped in reporting/templates/."""
    return (Path(__file__).resolve().parent / "templates" / name).read_text(encoding="utf-8")


# ─── Formatting ───────────────────────────────────────────────────────────────

def _fmt_ts(ts) -> str:
    """Format a timestamp for display. Accepts datetime, ISO string, or epoch.

    Timezone-aware inputs are converted to UTC before formatting; labelling a
    non-UTC wall-clock value as "UTC" would produce an incorrect timeline.
    Naive values are treated as UTC (the normalised event schema convention).
    """
    if not ts:
        return "N/A"
    try:
        if isinstance(ts, datetime):
            dt = ts
        else:
            s = str(ts).replace("Z", "+00:00")
            dt = datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, TypeError):
        return str(ts)


def _sev_rank(s: str) -> int:
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}.get(
        str(s).upper(), 0
    )


def _pri_rank(p: str) -> int:
    return {"P1": 4, "P2": 3, "P3": 2, "P4": 1}.get(str(p).upper(), 0)


# ─── File I/O ─────────────────────────────────────────────────────────────────

def _open_write(path: str):
    """Open a report for writing with owner-only permissions.

    Reports contain analysed log data and IOCs; on shared hosts they must not be
    world-readable (security audit F-08).
    """
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8")


# ─── Counting / Aggregation ───────────────────────────────────────────────────

def _ioc_total(iocs: Dict) -> int:
    """Total unique IOC count (prefers pre-computed field, falls back to summing)."""
    val = iocs.get("unique_total")
    if isinstance(val, (int, float)):
        return int(val)
    return sum(len(iocs.get(k, [])) for k, _ in IOC_CATEGORIES)


def _ingestion_summary(result_dict: Dict) -> Dict[str, Any]:
    """Canonical ingestion figures for every report writer.

    Legacy/nested keys (``parsed``, ``malformed``, ``quality_pct`` under
    ``ingestion.detail``) are accepted as fallbacks, but the top-level canonical
    keys are preferred so all formats show the same numbers.
    """
    ing = result_dict.get("ingestion") or {}
    detail = ing.get("detail") or {} if isinstance(ing, dict) else {}

    def _first(*keys, default=0):
        for k in keys:
            if isinstance(ing, dict) and ing.get(k) is not None:
                return ing[k]
            if isinstance(detail, dict) and detail.get(k) is not None:
                return detail[k]
        return default

    quality = _first("ingestion_quality", "quality_pct", default=100)
    try:
        quality = float(quality)
    except (TypeError, ValueError):
        quality = 100.0
    return {
        "files_processed": _first("files_processed", "files_discovered", default=0),
        "total_events": _first("total_events", default=0),
        "parsed_events": _first("parsed_events", "parsed", default=0),
        "malformed_events": _first("malformed_events", "malformed", default=0),
        "ingestion_quality": quality,
        "files": ing.get("files", []) if isinstance(ing, dict) else [],
    }


def _sev_counts(alerts: List[Dict]) -> Dict[str, int]:
    """Severity counts including INFO, so the values sum to ``len(alerts)``."""
    aliases = {"INFORMATIONAL": "INFO", "INFORMATION": "INFO"}
    c = Counter(aliases.get(str(a.get("severity", "UNKNOWN")).upper(),
                            str(a.get("severity", "UNKNOWN")).upper()) for a in alerts)
    return {s: c.get(s, 0) for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]}


def _ioc_provenance_rows(result_dict: Dict, limit: int = 40) -> List[Dict[str, Any]]:
    """Flatten ``iocs.ioc_details`` into report-ready provenance rows.

    ``ioc_details`` is keyed by ``(subtype, value)`` (encoded as
    ``"subtype:value"`` for JSON compatibility); older reports may still use
    plain value keys, so both shapes are accepted.
    """
    details = (result_dict.get("iocs") or {}).get("ioc_details") or {}
    rows: List[Dict[str, Any]] = []
    for key, rec in details.items():
        if not isinstance(rec, dict):
            continue
        sources = rec.get("source_files") or []
        rows.append({
            "value": rec.get("value", key),
            "type": rec.get("type", ""),
            "subtype": rec.get("subtype", ""),
            "confidence": rec.get("confidence", ""),
            "occurrences": rec.get("occurrences", 0),
            "source_file": ", ".join(str(s) for s in sources[:3]) or "-",
            "first_seen": rec.get("first_seen") or "-",
            "last_seen": rec.get("last_seen") or "-",
        })
    # Most informative first: alert-linked / high confidence / most occurrences.
    rows.sort(key=lambda r: (
        -int(r.get("occurrences") or 0) if str(r.get("occurrences", "")).isdigit() else 0,
        str(r.get("value", "")),
    ))
    return rows[:limit]


def _short_source(path: str, max_len: int = 48) -> str:
    """Compact, readable source label (no repeated absolute project path).

    Archive members keep their member name; the original full path is preserved
    in the structured report and in ``ioc_details.source_files``.
    """
    text = str(path or "")
    if not text or text == "-":
        return "-"
    # ZIP members are recorded as "<path>:<member>"; a Windows drive (C:\...)
    # is not a member separator.
    if ":" in text and not (len(text) > 1 and text[1] == ":" and text[0].isalpha()):
        candidate = text.split(":", 1)[1]
        if candidate and not candidate.startswith("/"):
            text = candidate
    if text.startswith("<upload>/"):
        text = text[len("<upload>/"):]
    parts = [p for p in text.replace("\\", "/").split("/") if p not in ("", ".")]
    if not parts:
        return text[:max_len]
    label = parts[-1]
    if label == "upload" and len(parts) > 1:
        label = f"{parts[-2]}/{label}"
    return label if len(label) <= max_len else label[:max_len - 1] + "…"


def _ioc_summary_rows(result_dict: Dict, limit: int = 40) -> List[Dict[str, Any]]:
    """Compact IOC rows: identity, observation confidence, time span, source count."""
    details = (result_dict.get("iocs") or {}).get("ioc_details") or {}
    rows = []
    for key, rec in details.items():
        if not isinstance(rec, dict):
            continue
        sources = rec.get("source_files") or []
        rows.append({
            "value": rec.get("value", key),
            "type": rec.get("type", ""),
            "confidence": rec.get("confidence", ""),
            "first_seen": _fmt_ts(rec.get("first_seen")),
            "last_seen": _fmt_ts(rec.get("last_seen")),
            "source_count": rec.get("source_file_count", len(sources)),
            "observations": rec.get("occurrences", 0),
            "sources": [_short_source(s) for s in sources],
        })
    rows.sort(key=lambda r: (-int(r["observations"] or 0), str(r["type"]), str(r["value"])))
    return rows[:limit]


def _source_index(rows: List[Dict[str, Any]], limit: int = 12) -> List[str]:
    """Unique compact source labels from IOC rows, previewed with a total."""
    seen: List[str] = []
    for row in rows:
        for name in row.get("sources") or []:
            if name != "-" and name not in seen:
                seen.append(name)
    return seen[:limit]


def _priority_counts(incidents: List[Dict]) -> Dict[str, int]:
    c = Counter(str(i.get("priority", "P4")) for i in incidents)
    return {p: c.get(p, 0) for p in ["P1", "P2", "P3", "P4"]}


# ─── Explanation / Suppression ────────────────────────────────────────────────

def _explain(alert: Dict) -> str:
    """Human-readable 'why this alert fired' text (lazy import to avoid circular dep)."""
    from ..explain import explanation_text
    return explanation_text(alert)


def _suppression_note(result_dict: Dict) -> str:
    """One-sentence note listing allowlist suppression, or '' when nothing was suppressed."""
    sup = (result_dict.get("detection_metrics") or {}).get("suppression") or {}
    n = sup.get("suppressed_count", 0)
    if not n:
        return ""
    kinds = Counter(i.get("alert_type", "?") for i in sup.get("items", []))
    top = ", ".join(f"{t} x{c}" for t, c in kinds.most_common(5))
    return (
        f"{n} alert(s) were suppressed by the configured allowlist ({top}). "
        f"They are listed with reasons in the JSON report."
    )


# ─── Timeline ─────────────────────────────────────────────────────────────────

def _timeline_rows(result_dict: Dict, limit: int = 40) -> List[Dict]:
    return list(result_dict.get("timeline") or [])[:limit]


# ─── XML Safety (for DOCX output) ─────────────────────────────────────────────

_XML_BAD = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff\ud800-\udfff]")


def _xml_safe(text: Any) -> str:
    """
    Strip characters that are illegal in XML 1.0.

    XML 1.0 permits: #x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]
    Everything else (NUL, C0 controls except TAB/LF/CR, surrogates, FFFE/FFFF) is stripped.

    Log content is attacker-controlled and Word documents are XML,
    so anything written to a DOCX must pass through here.
    """
    return _XML_BAD.sub("", str(text))


def _xml_safe_tree(obj: Any) -> Any:
    """Recursively apply _xml_safe to every string in a result structure (returns a copy)."""
    if isinstance(obj, str):
        return _xml_safe(obj)
    if isinstance(obj, dict):
        return {
            (_xml_safe(k) if isinstance(k, str) else k): _xml_safe_tree(v)
            for k, v in obj.items()
        }
    if isinstance(obj, (list, tuple)):
        return [_xml_safe_tree(v) for v in obj]
    return obj   
