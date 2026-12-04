"""
CLUESTREAM — Phase 4D relationship intelligence, timeline and confidence.

All conclusions are bounded, deterministic and evidence-backed. Qualitative
confidence has documented reasoning; no arbitrary percentages are produced.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

MAX_RELATIONSHIPS = 200
MAX_TIMELINE = 200


def _parse(stamp: Any) -> Optional[datetime]:
    if not stamp:
        return None
    try:
        text = str(stamp)
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _refs(alert: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [e for e in (alert.get("evidence") or []) if isinstance(e, dict)][:3]


def confidence_for(basis: str, dimensions: int, conflicts: int) -> Dict[str, str]:
    """Documented qualitative confidence, never an invented numeric percentage."""
    if conflicts:
        return {"level": "low", "reasoning": "conflicting attributes present; evidence preserved for review"}
    if dimensions >= 3 and basis == "observed":
        return {"level": "high", "reasoning": "three or more independent observed identity dimensions agree"}
    if dimensions >= 2:
        return {"level": "medium", "reasoning": "two independent observed identity dimensions agree"}
    return {"level": "low", "reasoning": "single or incomplete evidence dimension"}


def build_relationships(context: Dict[str, Any], alerts: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    rows = list(alerts or [])
    relationships: List[Dict[str, Any]] = []
    by_key: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for alert in rows:
        user = alert.get("username") or alert.get("successful_username")
        host = alert.get("hostname")
        if user and host:
            by_key[(str(user), str(host))].append(alert)

    for (user, host), group in sorted(by_key.items()):
        if len(relationships) >= MAX_RELATIONSHIPS:
            break
        if len(group) < 2:
            continue
        sources = sorted({str(a.get("source_ip")) for a in group if a.get("source_ip")})
        refs = [r for a in group for r in _refs(a)][:5]
        dimensions = 2 + (1 if len(sources) >= 2 else 0)
        relationships.append({
            "kind": "identity_host",
            "endpoints": [f"user:{user}", f"host:{host}"],
            "status": "observed" if all(a.get("source_ip") for a in group) else "inferred",
            "alert_ids": sorted(str(a.get("alert_id") or "") for a in group),
            "source_ips": sources,
            "evidence": refs,
            "confidence": confidence_for("observed", dimensions, 0),
            "rationale": "multiple alerts share the same user and host; source addresses preserved",
        })

    # Attack sequence: only alert-backed MITRE stages; gaps are explicitly inferred.
    stages = sorted({
        str((a.get("mitre_attack") or {}).get("tactic"))
        for a in rows
        if (a.get("mitre_attack") or {}).get("tactic") not in (None, "", "Unknown", "Multiple")
    })
    sequence = {
        "observed_stages": stages,
        "status": "observed" if stages else "unknown",
        "rationale": "stages are taken only from MITRE tactics attached to real alerts",
        "missing": "no stage claim made for stages without supporting alerts",
    }

    # Timeline intelligence with deterministic ordering and explicit conflicts.
    entries = []
    for alert in rows:
        stamp = alert.get("timestamp") or alert.get("first_seen")
        parsed = _parse(stamp)
        entries.append({
            "timestamp": stamp,
            "epoch": parsed.isoformat() if parsed else None,
            "alert_id": str(alert.get("alert_id") or ""),
            "source_ip": alert.get("source_ip"),
            "username": alert.get("username"),
            "evidence": _refs(alert)[:2],
            "timestamp_valid": parsed is not None,
        })
    entries.sort(key=lambda e: (e["epoch"] is None, str(e["epoch"] or ""), e["alert_id"]))
    timeline = entries[:MAX_TIMELINE]
    gaps = []
    for prev, curr in zip(timeline, timeline[1:]):
        a, b = _parse(prev["timestamp"]), _parse(curr["timestamp"])
        if a and b:
            gaps.append(round((b - a).total_seconds(), 3))

    # Contradictions are preserved, never silently resolved.
    contradictions = []
    grouped: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for alert in rows:
        source = alert.get("source_ip")
        stamp = alert.get("timestamp") or ""
        if source and stamp:
            grouped[(str(source), str(stamp)[:10])].append(alert)
    for (source, day), group in sorted(grouped.items()):
        users = sorted({str(a.get("username")) for a in group if a.get("username")})
        hosts = sorted({str(a.get("hostname")) for a in group if a.get("hostname")})
        if len(users) > 1 or len(hosts) > 1:
            contradictions.append({
                "source_ip": source, "day": day,
                "users": users, "hosts": hosts,
                "status": "contradiction",
                "rationale": "multiple identities or hosts reported for the same source/day; both preserved",
                "alert_ids": sorted(str(a.get("alert_id") or "") for a in group),
            })

    explanations = [
        "Relationships use at least two independent identity dimensions (user and host).",
        "Shared IP, username, hostname or time alone does not create a relationship.",
        "Attack stages are reported only when a real alert carries the MITRE tactic.",
        "Conflicting identities are preserved and labelled instead of being resolved silently.",
    ]
    return {
        "relationships": relationships,
        "attack_sequence": sequence,
        "timeline": timeline,
        "time_gaps_seconds": gaps,
        "contradictions": contradictions,
        "confidence_basis": confidence_for("observed", 2, 1 if contradictions else 0),
        "explanations": explanations,
        "limits": {"max_relationships": MAX_RELATIONSHIPS, "max_timeline": MAX_TIMELINE},
        "context_summary": {"identities": context.get("identities", {}),
                            "counts": context.get("counts", {})},
    }
