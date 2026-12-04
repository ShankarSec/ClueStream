"""Deterministic intelligence signals for investigations.

This module is deliberately *not* a machine-learning or language-model feature.
It derives bounded, explainable signals from alerts that the engine has already
produced: similar-alert clusters, volume bursts, rare techniques and busy hosts.

Design rules:
* no network access, no new dependencies, no model files;
* no new facts — every signal points back to existing alert identifiers;
* deterministic output for a given input, so tests and reports stay reproducible;
* advisory only: a signal is an analytical lead, never an evidence verdict.
"""
from __future__ import annotations

import hashlib
import math
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

MAX_SIGNALS = 5


def _parse_ts(value: Any) -> Optional[datetime]:
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _stamp(dt: Optional[datetime]) -> str:
    return dt.strftime("%Y-%m-%d %H:%M UTC") if dt else "unspecified time"


def _technique(alert: Dict[str, Any]) -> str:
    value = alert.get("mitre_attack") or alert.get("technique") or alert.get("mitre") or "Unmapped"
    if isinstance(value, dict):
        return str(value.get("id") or value.get("name") or "Unmapped")
    if isinstance(value, (list, tuple)):
        return str(value[0]) if value else "Unmapped"
    return str(value)


def _host(alert: Dict[str, Any]) -> str:
    value = alert.get("affected_hosts") or alert.get("host") or alert.get("destination_host")
    if isinstance(value, (list, tuple)):
        return str(value[0]) if value else "Unspecified host"
    return str(value or "Unspecified host")


def _user(alert: Dict[str, Any]) -> str:
    return str(alert.get("username") or alert.get("user") or "Unspecified user")


def _alert_id(alert: Dict[str, Any], index: int) -> str:
    return str(alert.get("alert_id") or alert.get("id") or f"ALERT-{index:04d}")


def cluster_alerts(alerts: Iterable[Dict[str, Any]], window_minutes: int = 15) -> List[Dict[str, Any]]:
    """Group alerts sharing technique, host and identity inside a time window.

    A cluster is a working hypothesis about related activity — not proof that
    the alerts share a root cause.
    """
    rows = list(alerts or [])
    buckets: Dict[Tuple[str, str, str], List[Tuple[Optional[datetime], int, Dict[str, Any]]]] = defaultdict(list)
    for index, alert in enumerate(rows):
        if not isinstance(alert, dict):
            continue
        key = (_technique(alert), _host(alert), _user(alert))
        buckets[key].append((_parse_ts(alert.get("timestamp") or alert.get("last_seen")), index, alert))

    clusters: List[Dict[str, Any]] = []
    for (technique, host, user), items in buckets.items():
        items.sort(key=lambda item: (item[0] is None, item[0] or datetime.max.replace(tzinfo=timezone.utc)))
        current: List[Tuple[Optional[datetime], int, Dict[str, Any]]] = []

        def flush() -> None:
            if len(current) < 2:
                return
            stamps = [item[0] for item in current if item[0] is not None]
            first, last = (min(stamps), max(stamps)) if stamps else (None, None)
            identities = [_alert_id(item[2], item[1]) for item in current]
            digest = hashlib.sha256("|".join([technique, host, user, identities[0]]).encode("utf-8")).hexdigest()[:10]
            clusters.append({
                "id": f"CL-{digest.upper()}",
                "technique": technique,
                "host": host,
                "user": user,
                "count": len(current),
                "first": _stamp(first),
                "last": _stamp(last),
                "alerts": identities[:10],
                "note": "Similarity cluster: shared technique, host and identity within the time window.",
            })

        for item in items:
            if current and item[0] and current[-1][0]:
                if item[0] - current[-1][0] > timedelta(minutes=window_minutes):
                    flush()
                    current = []
            current.append(item)
        flush()

    clusters.sort(key=lambda c: (-c["count"], c["id"]))
    return clusters


def detect_anomalies(alerts: Iterable[Dict[str, Any]], window_minutes: int = 10) -> List[Dict[str, Any]]:
    """Find bounded statistical outliers in alert volume and technique variety."""
    rows = [a for a in alerts if isinstance(a, dict)]
    if len(rows) < 3:
        return []

    findings: List[Dict[str, Any]] = []
    stamps = [_parse_ts(a.get("timestamp") or a.get("last_seen")) for a in rows]
    valid = [ts for ts in stamps if ts is not None]
    if valid:
        start = min(valid).replace(second=0, microsecond=0)
        step = timedelta(minutes=window_minutes)
        buckets: Counter = Counter()
        for ts in valid:
            buckets[int((ts - start).total_seconds() // (window_minutes * 60))] += 1
        counts = list(buckets.values())
        mean = sum(counts) / len(counts)
        for bucket, count in sorted(buckets.items()):
            others = [c for b, c in buckets.items() if b != bucket]
            baseline = sum(others) / len(others) if others else 0.0
            threshold = max(3.0, baseline * 2 + 1)
            if count >= threshold:
                begin = start + bucket * step
                findings.append({
                    "kind": "Volume burst",
                    "title": f"{count} alerts in one {window_minutes}-minute window",
                    "detail": f"Window beginning {_stamp(begin)}; baseline {mean:.1f} alerts per window.",
                    "alerts": [_alert_id(a, i) for i, a in enumerate(rows)
                               if stamps[i] and begin <= stamps[i] < begin + step][:10],
                })

    technique_counts = Counter(_technique(a) for a in rows)
    rare = [name for name, count in technique_counts.items() if count == 1]
    if len(technique_counts) > 1 and len(rare) <= 3:
        for name in sorted(rare):
            findings.append({
                "kind": "Rare technique",
                "title": f"Single observation of {name}",
                "detail": f"Appears once among {len(rows)} alerts; validate before treating as significant.",
                "alerts": [_alert_id(a, i) for i, a in enumerate(rows) if _technique(a) == name][:10],
            })

    host_counts = Counter(_host(a) for a in rows)
    if len(host_counts) > 1:
        values = list(host_counts.values())
        mean = sum(values) / len(values)
        variance = sum((v - mean) ** 2 for v in values) / len(values)
        threshold = max(3.0, mean + 2 * math.sqrt(variance))
        for host, count in host_counts.most_common(3):
            if count >= threshold:
                findings.append({
                    "kind": "Busy host",
                    "title": f"{host}: {count} alerts",
                    "detail": f"Above the per-host baseline of {mean:.1f} alerts; check normal activity levels.",
                    "alerts": [_alert_id(a, i) for i, a in enumerate(rows) if _host(a) == host][:10],
                })

    findings.sort(key=lambda f: (f["kind"], f["title"]))
    return findings[:MAX_SIGNALS]


def build_signals(result: Any, *, limit: int = MAX_SIGNALS) -> Dict[str, Any]:
    """Return a report/dashboard-ready deterministic intelligence summary."""
    alerts = result.get("alerts") if isinstance(result, dict) else result
    clusters = cluster_alerts(alerts or [])
    anomalies = detect_anomalies(alerts or [])
    return {
        "method": ("Deterministic pattern analysis of existing alerts. No model, no network, "
                   "no new facts. Signals are investigative leads, not evidence verdicts."),
        "cluster_total": len(clusters),
        "anomaly_total": len(anomalies),
        "clusters": clusters[:limit],
        "anomalies": anomalies[:limit],
    }
