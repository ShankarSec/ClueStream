"""Distributed-attack correlation (Phase 2 of the CLUESTREAM roadmap).

Unlike the incident correlator in :mod:`cluestream.correlation`, which groups
alerts by shared entities after detection, this module works on *events* and
looks for coordinated activity across several sources within a time window.

A correlation is only produced when all of the following hold:

* at least ``min_sources`` distinct source IPs,
* at least ``min_events`` events,
* all events share a comparable target and fall in the same time window, and
* their behavioural signatures are sufficiently similar.

Each result separates ``observed`` facts (counts, IPs, targets, timestamps,
evidence references) from ``inferred`` relationships (a qualitative confidence
label and an explicit caveat). Unrelated events sharing only an IP, username or
similar timestamp are NOT merged.
"""
from __future__ import annotations

import hashlib
import re
from bisect import bisect_right
from collections import defaultdict
from datetime import timedelta
from typing import Any, Dict, Iterable, List

from .detections._common import _ev_to_dict, _isoformat, _ts

_AUTH = frozenset({"authentication_failure", "authentication_success"})
_WEB = frozenset({"http_request", "apache_request", "apache_error", "nginx_error", "iis_request"})
_PATH_TOKEN = re.compile(r"\b\d+\b")
# Bounded work for the pairwise similarity step. A bucket can legitimately hold
# thousands of sources; comparing every pair is quadratic. A deterministic
# even sample keeps the cost constant while remaining representative.
_MAX_SIMILARITY_SOURCES = 256
# Upper bound on how many events a single time window contributes to a bucket.
# Without it, a wide window containing thousands of events is re-materialised
# for every start index even when no correlation can be produced.
_MAX_BUCKET_EVENTS = 512


def _target(d: Dict[str, Any]) -> str:
    """Normalised comparable target (numeric path segments collapsed), lowercased.

    Used both by the behaviour signature and by the shared-target guard so that
    events such as ``/users/123`` and ``/users/456`` correlate as one target.
    """
    target = d.get("dest_ip") or d.get("hostname") or d.get("target_host")
    if not target:
        extra = d.get("extra") or {}
        request = str(extra.get("request_path") or extra.get("request") or extra.get("url") or "")
        if request:
            path = request.split("?", 1)[0].split("#", 1)[0]
            target = _PATH_TOKEN.sub("{id}", path)
    return str(target).lower() if target else ""


def _behaviors(d: Dict[str, Any]) -> frozenset:
    """Normalised behaviour signature: event type + target + username if any."""
    parts = [str(d.get("event_type") or "")]
    target = _target(d)
    if target:
        parts.append("target=" + target)
    if d.get("event_type") in _AUTH and d.get("username"):
        parts.append("user=" + str(d["username"]).lower())
    return frozenset(parts)


def _jaccard(a: frozenset, b: frozenset) -> float:
    if not a and not b:
        return 0.0
    return len(a & b) / len(a | b)


def _similarity(per_source: Dict[str, set]) -> float:
    """Average pairwise Jaccard similarity, computed with a running accumulator.

    The old implementation materialised every pairwise score in a list, which
    was O(S^2) in both time and memory. Identical behaviour unions short-circuit
    to 1.0, and large source sets are sampled deterministically so the pairwise
    loop is bounded regardless of bucket size.
    """
    ips = sorted(per_source)
    if len(ips) < 2:
        return 0.0
    unions = [frozenset(per_source[ip]) for ip in ips]
    first = unions[0]
    if all(u == first for u in unions[1:]):
        return 0.0 if not first else 1.0
    if len(unions) > _MAX_SIMILARITY_SOURCES:
        step = (len(unions) - 1) / (_MAX_SIMILARITY_SOURCES - 1)
        sampled = [unions[min(len(unions) - 1, round(i * step))]
                   for i in range(_MAX_SIMILARITY_SOURCES)]
        unions = sampled
    total = 0.0
    pairs = 0
    for i, a in enumerate(unions):
        for b in unions[i + 1:]:
            total += _jaccard(a, b)
            pairs += 1
    return total / pairs if pairs else 0.0


def _evidence_ref(d: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "source_file": d.get("source_file", ""),
        "line_number": d.get("line_number", 0),
        "timestamp": _isoformat(_ts(d)),
        "event_type": d.get("event_type", ""),
        "source_ip": d.get("source_ip"),
        "raw_preview": str(d.get("raw", d.get("raw_line", "")))[:180],
    }


def _confidence_label(similarity: float, sources: int, events: int) -> str:
    if similarity >= 0.8 and sources >= 3 and events >= 8:
        return "high"
    if similarity >= 0.6:
        return "moderate"
    return "low"


def correlate_distributed_activity(
    events: Iterable[Any],
    *,
    window_minutes: int = 30,
    min_sources: int = 2,
    min_events: int = 4,
    similarity_threshold: float = 0.5,
    max_evidence: int = 10,
) -> List[Dict[str, Any]]:
    """Find candidate distributed activity; never asserts a single attacker.

    ``similarity_threshold`` is the minimum average behavioural similarity
    between the participating source IPs (0.0 - 1.0).
    """
    if window_minutes <= 0 or min_sources < 2 or min_events < 2:
        raise ValueError("window_minutes > 0, min_sources >= 2 and min_events >= 2 are required")
    if not 0.0 <= similarity_threshold <= 1.0:
        raise ValueError("similarity_threshold must be between 0 and 1")

    window = timedelta(minutes=window_minutes)
    candidates = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") not in _AUTH | _WEB or not d.get("source_ip"):
            continue
        # A finding always requires one shared, non-empty target. Dropping
        # target-less events here (rather than after bucketing) prevents
        # ordinary auth logs from forming one giant bucket with O(S^2) work.
        if not _target(d):
            continue
        ts = _ts(d)
        if ts is None:
            continue
        candidates.append((ts, d))

    # Group by the (normalised) target: a valid correlation always has exactly
    # one target, so different targets must never share a bucket. Timestamps are
    # sorted within each group, giving an O(log n) window boundary and a single
    # pass over each group's events.
    candidates.sort(key=lambda pair: (_target(pair[1]), pair[0]))
    times = [ts for ts, _ in candidates]
    event_targets = [_target(d) for _, d in candidates]
    group_end = [0] * len(candidates)
    i = 0
    while i < len(candidates):
        j = i + 1
        while j < len(candidates) and event_targets[j] == event_targets[i]:
            j += 1
        for k in range(i, j):
            group_end[k] = j
        i = j
    results: List[Dict[str, Any]] = []
    used: set = set()
    for start, (t0, _) in enumerate(candidates):
        if start in used:
            continue
        end = min(bisect_right(times, t0 + window), group_end[start])
        # Walk the window in order but stop after a bounded number of events;
        # slicing candidates[start:end] would copy the whole window for every
        # start index (quadratic time when many sources share a wide window).
        bucket = []
        for idx in range(start, end):
            if idx in used:
                continue
            bucket.append(candidates[idx])
            if len(bucket) >= _MAX_BUCKET_EVENTS:
                break
        # Consume the window even when it yields no finding: reprocessing the
        # same overlapping windows was the quadratic blow-up for low-similarity
        # or otherwise unproductive buckets.
        used.update(range(start, end))
        if len(bucket) < min_events:
            continue
        sources = sorted({str(d.get("source_ip")) for _, d in bucket})
        if len(sources) < min_sources:
            continue
        # Use the same normalised target as the behaviour signature, so
        # comparable paths correlate. Target-less events were filtered out
        # above, so no finding can ever carry target "unspecified".
        target = event_targets[start]
        per_source: Dict[str, set] = defaultdict(set)
        for _, d in bucket:
            per_source[str(d["source_ip"])].add(_behaviors(d))
        # Each source may exhibit several behaviours; represent the source by
        # the union of its behaviours for similarity comparison.
        union_behaviors = {ip: set().union(*sigs) for ip, sigs in per_source.items()}
        similarity = _similarity(union_behaviors)
        if similarity < similarity_threshold:
            continue

        ordered = [d for _, d in bucket]
        first = _isoformat(t0)
        last = _isoformat(max(ts for ts, _ in bucket))
        key = "|".join([target, first, *sources])
        corr_id = "DIST-" + hashlib.sha256(key.encode()).hexdigest()[:10].upper()
        label = _confidence_label(similarity, len(sources), len(bucket))
        results.append({
            "correlation_id": corr_id,
            "target": target,
            "window_minutes": window_minutes,
            "observed": {
                "first_seen": first,
                "last_seen": last,
                "target": target,
                "event_count": len(bucket),
                "source_ips": sources,
                "event_types": sorted({str(d.get("event_type")) for d in ordered}),
                "usernames": sorted({str(d.get("username")) for d in ordered if d.get("username")}),
                "behavioural_similarity": round(similarity, 2),
            },
            "inferred": {
                "relationship": "possible coordinated activity",
                "confidence": label,
                "caveat": (
                    "Shared infrastructure (NAT, proxy, VPN) or a common automated client can produce "
                    "similar patterns. This is a lead for investigation, not proof of coordination or compromise."
                ),
            },
            "supporting_evidence": [_evidence_ref(d) for d in ordered[:max_evidence]],
            "evidence_count": len(bucket),
            "limitations": [
                "No external reputation or geolocation data is used.",
                "Events without parseable timestamps are excluded.",
                "Similarity is computed from normalised behaviour, not from source identity alone.",
            ],
        })

    results.sort(key=lambda r: (-r["observed"]["event_count"], r["correlation_id"]))
    return results
