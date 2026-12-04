"""Shared helpers for all detection modules: time parsing, O(N) sliding windows, alert construction."""
from __future__ import annotations

import hashlib
import logging
from functools import lru_cache
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ..investigation_identity import attach_evidence_identity


log = logging.getLogger("cluestream.detections")


def _det_id(alert_type: str, *parts) -> str:
    h = hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:10].upper()
    return f"{alert_type[:8]}-{h}"


@lru_cache(maxsize=262144)
def _parse_ts_str(text: str) -> Optional[datetime]:
    """Parse an ISO-8601 string once; results are memoised (O(1) on repeat)."""
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _ts(event) -> Optional[datetime]:
    val = event.get("timestamp") if isinstance(event, dict) else getattr(event, "timestamp", None)
    if not val:
        return None
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    return _parse_ts_str(str(val))


def _field(event, *keys):
    if isinstance(event, dict):
        for k in keys:
            v = event.get(k)
            if v is not None:
                return v
    else:
        for k in keys:
            v = getattr(event, k, None)
            if v is not None:
                return v
    return None


def _ev_to_dict(ev) -> Dict:
    if isinstance(ev, dict):
        return ev
    return ev.to_dict()


def _sort_with_ts(evs: list):
    """Return (events sorted by time, parallel list of datetimes). Timestamps parsed once.

    Phase 2: for a SpillableEventBuffer the (order, times) index is cached and shared, so
    the ~20 full-corpus sorts become one. The key function and stable ordering are
    deliberately identical to the original implementation: a stable sort of
    ``range(len(evs))`` keyed by ``_ts``. Grouped subsets (plain lists) are unchanged.
    """
    if hasattr(evs, "sorted_index"):
        from ..event_store import OrderedEventSequence
        order, times = evs.sorted_index(_ts)
        return OrderedEventSequence(evs, order, times), [times[k] for k in order]
    times = [_ts(e) for e in evs]
    order = sorted(range(len(evs)), key=times.__getitem__)
    return [evs[k] for k in order], [times[k] for k in order]


class _Windows:
    """
    O(N) two-pointer sliding window over a time-sorted list.

    Yields (i, j, t0, metric) where events[i:j] fall within `window` of events[i].
    metric is j-i by default, the number of distinct `keys` in the window, or the
    sum of `weights` in the window. Call skip_to(j) after alerting to jump past
    the burst (non-overlapping windows, avoids one alert per start event).
    """

    def __init__(self, times, window, keys=None, weights=None):
        self.times, self.window, self.keys, self.weights = times, window, keys, weights
        self._skip = None

    def skip_to(self, j: int) -> None:
        self._skip = j

    def __iter__(self):
        times, keys, weights = self.times, self.keys, self.weights
        n = len(times)
        counts: Dict[Any, int] = {}
        total = 0
        i = j = 0
        while i < n:
            limit = times[i] + self.window
            while j < n and times[j] <= limit:
                if keys is not None:
                    counts[keys[j]] = counts.get(keys[j], 0) + 1
                if weights is not None:
                    total += weights[j]
                j += 1
            if keys is not None:
                metric = len(counts)
            elif weights is not None:
                metric = total
            else:
                metric = j - i
            self._skip = None
            yield i, j, times[i], metric
            nxt = i + 1
            if self._skip is not None and self._skip > nxt:
                nxt = min(self._skip, n)
            while i < nxt:
                if keys is not None:
                    c = counts[keys[i]] - 1
                    if c:
                        counts[keys[i]] = c
                    else:
                        del counts[keys[i]]
                if weights is not None:
                    total -= weights[i]
                i += 1
            if j < i:
                j = i


def _build_evidence(events: list, max_items: int = 10) -> List[Dict]:
    out = []
    for ev in events[:max_items]:
        d = _ev_to_dict(ev)
        raw = d.get("raw", d.get("raw_line", "")) or ""
        digest = d.get("raw_sha256") or (hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest() if raw else "")
        out.append({
            "event_id":    d.get("event_id", ""),
            "source_file": d.get("source_file", ""),
            "line_number": d.get("line_number", 0),
            "source_record_number": d.get("source_record_number"),
            "timestamp":   str(d.get("timestamp", "")) if d.get("timestamp") else None,
            "raw_line":    raw[:300],
            "raw_sha256":  digest,
        })
    return out


def _isoformat(ts) -> Optional[str]:
    if ts is None:
        return None
    if isinstance(ts, datetime):
        return ts.isoformat()
    return str(ts)


def _make_alert(
    alert_type: str,
    name: str,
    severity: str,
    confidence: float,
    description: str,
    rationale: str,
    recommendation: str,
    mitre_attack: Dict,
    evidence_events: list,
    evidence_source_complete: bool = False,
    evidence_identity_reason: str = "",
    evidence_identity_events: Optional[list] = None,
    **kwargs,
) -> Dict[str, Any]:
    # Include the detector name and the identity of the matched records: two
    # distinct findings for the same entity (e.g. SQLi and traversal from one
    # IP, or two S3 exposures) must not share an alert_id and be deduplicated
    # into one (audit findings SEC-02 / DET-02).
    evidence_key = "|".join(
        f"{e.get('source_file', '')}:{e.get('line_number', '')}"
        for e in (evidence_events or [])[:8] if isinstance(e, dict)
    )
    det_id = _det_id(
        alert_type,
        *[kwargs.get(k, "") for k in ("source_ip", "username", "hostname")],
        name, evidence_key,
    )
    evidence = _build_evidence(evidence_events)
    timestamps = [_ts(ev) for ev in evidence_events if _ts(ev)]

    alert = {
        "alert_id":       det_id,
        "alert_type":     alert_type,
        "name":           name,
        "severity":       severity,
        "confidence":     round(confidence, 1),
        "description":    description,
        "rationale":      rationale,
        "recommendation": recommendation,
        "mitre_attack":   mitre_attack,
        "evidence":       evidence,
        # AUD-DET-01: an alert is a *detection finding*, distinct from the raw
        # events it references and from any incident/chain built later.
        "finding_type":   "detection_alert",
        "detection_rule": alert_type,
        "evidence_refs":  [f"{e.get('source_file', '')}:{e.get('line_number', '')}"
                           for e in (evidence_events or [])[:25] if isinstance(e, dict)],
        "evidence_count": len(evidence),
        "first_seen":     _isoformat(min(timestamps)) if timestamps else None,
        "last_seen":      _isoformat(max(timestamps)) if timestamps else None,
        "timestamp":      _isoformat(min(timestamps)) if timestamps else None,
    }
    alert.update(kwargs)
    attach_evidence_identity(
        alert, evidence_events,
        source_complete=evidence_source_complete,
        reason=evidence_identity_reason,
        identity_events=evidence_identity_events,
    )
    return alert


def _who(d: dict, key: str = "source_ip") -> str:
    """Human-readable origin for alert text: never prints 'None' when the field exists but is empty."""
    val = d.get(key)
    return str(val) if val not in (None, "", "-") else "an unknown source"
