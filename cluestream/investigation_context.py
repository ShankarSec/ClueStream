"""
CLUESTREAM — Phase 4C investigation context model.

Builds bounded, evidence-backed context from alerts. Every relationship is
labelled observed or inferred with an explicit rationale; no maliciousness is
inferred from a single shared attribute.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, Iterable, List, Set, Tuple

MAX_IDENTITIES = 200
MAX_REFS = 200
MAX_CORRELATIONS = 200


def _add(bucket: Set[str], value: Any, missing: List[str], label: str) -> None:
    if value in (None, "", "None", "Unknown"):
        return
    if len(bucket) < MAX_IDENTITIES:
        bucket.add(str(value))
    else:
        missing.append(f"{label} identity list truncated at {MAX_IDENTITIES}")


def _ref(alert: Dict[str, Any]) -> Dict[str, Any]:
    evidence = alert.get("evidence") or []
    first = evidence[0] if evidence and isinstance(evidence[0], dict) else {}
    return {
        "alert_id": str(alert.get("alert_id") or ""),
        "event_id": str(first.get("event_id") or ""),
        "source_file": str(first.get("source_file") or ""),
        "line_number": first.get("line_number"),
        "timestamp": alert.get("timestamp"),
    }


def build_investigation_context(alerts: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Return deterministic, bounded context with evidence-backed rationale."""
    rows = list(alerts or [])
    users: Set[str] = set()
    hosts: Set[str] = set()
    sources: Set[str] = set()
    destinations: Set[str] = set()
    processes: Set[str] = set()
    services: Set[str] = set()
    refs: List[Dict[str, Any]] = []
    missing: List[str] = []
    timestamps: List[str] = []

    source_by_user: Dict[str, Set[str]] = defaultdict(set)
    host_by_user: Dict[str, Set[str]] = defaultdict(set)
    pair_alerts: Dict[Tuple[str, str, str], List[str]] = defaultdict(list)

    for alert in rows:
        user = alert.get("username") or alert.get("successful_username")
        _add(users, user, missing, "user")
        for value in alert.get("affected_users") or []:
            _add(users, value, missing, "user")
        _add(hosts, alert.get("hostname"), missing, "host")
        for value in alert.get("affected_hosts") or []:
            _add(hosts, value, missing, "host")
        _add(sources, alert.get("source_ip"), missing, "source")
        _add(destinations, alert.get("dest_ip"), missing, "destination")
        process = alert.get("process") or (alert.get("extra") or {}).get("process")
        _add(processes, process, missing, "process")
        _add(services, alert.get("service"), missing, "service")
        stamp = alert.get("timestamp") or alert.get("first_seen")
        if stamp:
            timestamps.append(str(stamp))
        else:
            missing.append(f"missing timestamp for alert {alert.get('alert_id')}")
        if len(refs) < MAX_REFS:
            refs.append(_ref(alert))
        if user and alert.get("source_ip"):
            source_by_user[str(user)].add(str(alert["source_ip"]))
        if user and alert.get("hostname"):
            host_by_user[str(user)].add(str(alert["hostname"]))
        if user and alert.get("hostname") and alert.get("source_ip"):
            pair_alerts[(str(user), str(alert["hostname"]), str(alert["source_ip"]))].append(
                str(alert.get("alert_id") or ""))

    correlations = []
    for (user, host, source), ids in sorted(pair_alerts.items()):
        if len(ids) < 2 or len(correlations) >= MAX_CORRELATIONS:
            continue
        correlations.append({
            "kind": "user_host_source",
            "user": user,
            "host": host,
            "source_ip": source,
            "alert_ids": sorted(set(ids)),
            "status": "inferred",
            "rationale": "two or more alerts share the same user, host and source IP",
            "evidence": [r for r in refs if r["alert_id"] in set(ids)][:5],
        })

    source_switching = []
    for user, ips in sorted(source_by_user.items()):
        if len(ips) > 1:
            source_switching.append({
                "user": user,
                "source_ips": sorted(ips),
                "status": "observed",
                "relationship": "inferred",
                "rationale": "one identity was observed from multiple source addresses; no maliciousness inferred",
                "evidence": [r for r in refs if r["alert_id"] and user in str(r)][:5],
            })

    return {
        "identities": {
            "users": sorted(users), "hosts": sorted(hosts),
            "source_ips": sorted(sources), "dest_ips": sorted(destinations),
            "processes": sorted(processes), "services": sorted(services),
        },
        "counts": {
            "alerts": len(rows), "evidence_refs": len(refs),
            "distinct_users": len(users), "distinct_hosts": len(hosts),
            "distinct_sources": len(sources), "distinct_destinations": len(destinations),
        },
        "first_seen": min(timestamps) if timestamps else None,
        "last_seen": max(timestamps) if timestamps else None,
        "correlations": correlations,
        "source_switching": source_switching,
        "evidence": refs,
        "missing_context": sorted(set(missing)),
        "limits": {"max_identities": MAX_IDENTITIES, "max_refs": MAX_REFS,
                   "max_correlations": MAX_CORRELATIONS},
    }
