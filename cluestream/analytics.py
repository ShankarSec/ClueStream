"""CLI/report analytics computed in one pass over the normalised events (volume over time, network top-N, event mix).

No external enrichment is performed: ``geo.available`` is always False unless a future enrichment source fills it,
and the console hides the map in that case.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

_NETWORK_TYPES = {"firewall_connection", "network_connection", "dns_query", "ids_alert", "vpc_flow"}
MAX_BUCKETS = 48
TOP_N = 10


def _parse(ts: Any):
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _top(counter: Counter, n: int = TOP_N) -> List[Dict[str, Any]]:
    return [{"key": str(k), "count": v} for k, v in counter.most_common(n)]


def build_analytics(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    times: List[datetime] = []
    types: Counter = Counter()
    src: Counter = Counter()
    dst: Counter = Counter()
    ports: Counter = Counter()
    pairs: Counter = Counter()
    net_events = 0
    for e in events:
        t = _parse(e.get("timestamp"))
        if t:
            times.append(t)
        et = e.get("event_type") or "unknown"
        types[et] += 1
        if et in _NETWORK_TYPES or (e.get("source_ip") and e.get("dest_ip")):
            net_events += 1
            if e.get("source_ip"):
                src[e["source_ip"]] += 1
            if e.get("dest_ip"):
                dst[e["dest_ip"]] += 1
            if e.get("port"):
                ports[e["port"]] += 1
            if e.get("source_ip") and e.get("dest_ip"):
                pairs[(e["source_ip"], e["dest_ip"])] += 1
    volume: List[Dict[str, Any]] = []
    if times:
        lo, hi = min(times), max(times)
        span = max((hi - lo).total_seconds(), 1.0)
        step = max(60, int(span // MAX_BUCKETS) + 1)
        counts: Counter = Counter(int((t - lo).total_seconds() // step) for t in times)
        for i in range(int(span // step) + 1):
            volume.append({"t": (lo + timedelta(seconds=i * step)).isoformat(), "count": counts.get(i, 0)})
    return {
        "event_volume": volume,
        "event_types": _top(types, 12),
        "network": {
            "events": net_events,
            "top_sources": _top(src), "top_destinations": _top(dst), "top_ports": _top(ports),
            "top_flows": [{"src": a, "dst": b, "count": n} for (a, b), n in pairs.most_common(TOP_N)],
            "unique_sources": len(src), "unique_destinations": len(dst),
        },
        "geo": {"available": False, "reason": "No GeoIP enrichment source is configured."},
    }
