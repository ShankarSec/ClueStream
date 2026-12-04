"""Multi-stage attack-chain detection, built from *alerts* (not from raw event types)."""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Dict, List, Optional

from ..correlation import (
    DEFAULT_CORRELATION_WINDOW_MINUTES, _all_timestamps, _canonical_ip, _canonical_host,
    _canonical_user, _identity_conflict, _within_window,
)
from ._common import _make_alert
from ..investigation_identity import attach_derived_incomplete_identity

# MITRE tactics that count as distinct kill-chain stages
_STAGES = {
    "Reconnaissance": "Reconnaissance", "Discovery": "Reconnaissance",
    "Initial Access": "Initial Access", "Credential Access": "Credential Access", "Execution": "Execution",
    "Persistence": "Persistence", "Privilege Escalation": "Privilege Escalation", "Defense Evasion": "Defense Evasion",
    "Lateral Movement": "Lateral Movement", "Collection": "Collection", "Command and Control": "Command and Control",
    "Exfiltration": "Exfiltration", "Impact": "Impact",
}

# One-line rollback switch: False restores the exact original pairwise implementation.
_USE_INDEXED_FILTER = True


def _detect_attack_chain_pairwise(
    events: list,
    alerts: Optional[List[Dict]] = None,
    min_stages: int = 3,
    window_minutes: Optional[int] = DEFAULT_CORRELATION_WINDOW_MINUTES,
) -> List[Dict]:
    """ORIGINAL pairwise reference implementation (Phase 3 oracle). Do not edit."""
    if not alerts:
        return []
    by_entity: Dict[tuple, List[Dict]] = defaultdict(list)
    for a in alerts:
        if a.get("alert_type") == "ATTACK_CHAIN":
            continue
        tactic = (a.get("mitre_attack") or {}).get("tactic", "")
        if tactic not in _STAGES:
            continue
        for kind, canon in (("source_ip", _canonical_ip), ("username", _canonical_user),
                            ("hostname", _canonical_host)):
            value = canon(a.get(kind))
            if value:
                by_entity[(kind, value)].append(a)
    out: List[Dict] = []
    seen = set()
    for (kind, ent), group in by_entity.items():
        # Reject pairs whose only link is a shared IP with conflicting users.
        filtered = []
        for a in group:
            if all(
                not _identity_conflict(
                    {_canonical_user(a.get("username")) or ""} - {""},
                    {_canonical_host(a.get("hostname")) or ""} - {""},
                    {_canonical_user(b.get("username")) or ""} - {""},
                    {_canonical_host(b.get("hostname")) or ""} - {""},
                )
                and _within_window(a, b, window_minutes)
                for b in filtered
            ):
                filtered.append(a)
        group = filtered
        stages = []
        for a in group:
            st = _STAGES[a["mitre_attack"]["tactic"]]
            if st not in stages:
                stages.append(st)
        if len(stages) < min_stages:
            continue
        sig = tuple(sorted(a.get("alert_id", "") for a in group))
        if sig in seen:
            continue
        seen.add(sig)
        alert = _make_alert(
            alert_type="ATTACK_CHAIN", name="Multi-Stage Attack Chain Detected", severity="CRITICAL", confidence=65,
            description=f"{kind.replace('_', ' ')} {ent} is associated with alerts spanning {len(stages)} stages: {' → '.join(stages)}",
            rationale=f"Alerts from {len(group)} detections point at the same {kind.replace('_', ' ')}, and cover {len(stages)} distinct "
                      "ATT&CK tactics - a pattern of coordinated activity rather than an isolated event.",
            recommendation="Treat as an active incident: isolate the entity, preserve evidence, and review all linked alerts together.",
            mitre_attack={"id": "Multiple", "name": "Multi-Stage Attack", "tactic": "Multiple", "url": "https://attack.mitre.org/"},
            evidence_events=[], **{kind: ent},
        )
        alert["evidence"] = [e for a in group[:6] for e in (a.get("evidence") or [])[:2]][:10]
        alert["evidence_count"] = len(alert["evidence"])
        alert["linked_alert_ids"] = [a.get("alert_id") for a in group]
        attach_derived_incomplete_identity(alert)
        out.append(alert)
    return out


def _filter_group_pairwise(group: List[Dict], window_minutes: Optional[int]) -> List[Dict]:
    """Original pairwise filter, extracted verbatim for the rollback switch.

    Predicate, comparison order and accepted-alert order are identical to the
    reference oracle ``_detect_attack_chain_pairwise``.
    """
    filtered = []
    for a in group:
        if all(
            not _identity_conflict(
                {_canonical_user(a.get("username")) or ""} - {""},
                {_canonical_host(a.get("hostname")) or ""} - {""},
                {_canonical_user(b.get("username")) or ""} - {""},
                {_canonical_host(b.get("hostname")) or ""} - {""},
            )
            and _within_window(a, b, window_minutes)
            for b in filtered
        ):
            filtered.append(a)
    return filtered


def _filter_group_indexed(group: List[Dict], window_minutes: Optional[int]) -> List[Dict]:
    """Provably equivalent O(k) replacement for the pairwise filter.

    Counters include ONLY accepted alerts with a non-empty canonical username.
    `matched` counts those sharing the incoming user (or host) via inclusion-exclusion;
    `total_with_users - matched` is exactly the number of accepted alerts that
    conflict with the incoming alert under `_identity_conflict`.
    """
    total_with_users = 0
    user_counts: Dict[str, int] = defaultdict(int)
    host_counts: Dict[str, int] = defaultdict(int)
    user_host_counts: Dict[tuple, int] = defaultdict(int)
    min_max_b = None
    max_min_b = None
    window_delta = None if window_minutes is None else timedelta(seconds=max(0, window_minutes) * 60)
    filtered: List[Dict] = []

    for a in group:
        u = _canonical_user(a.get("username")) or ""
        h = _canonical_host(a.get("hostname")) or ""
        ok = True
        if u:
            matched = user_counts.get(u, 0)
            if h:
                matched += host_counts.get(h, 0)
                matched -= user_host_counts.get((u, h), 0)
            ok = (total_with_users - matched) == 0

        times_a = _all_timestamps(a)
        if ok and window_delta is not None and times_a and min_max_b is not None:
            lo_a, hi_a = min(times_a), max(times_a)
            ok = (min_max_b >= lo_a - window_delta and max_min_b <= hi_a + window_delta)

        if ok:
            filtered.append(a)
            if u:
                total_with_users += 1
                user_counts[u] += 1
                if h:
                    host_counts[h] += 1
                    user_host_counts[(u, h)] += 1
            if times_a:
                mx, mn = max(times_a), min(times_a)
                min_max_b = mx if min_max_b is None else min(min_max_b, mx)
                max_min_b = mn if max_min_b is None else max(max_min_b, mn)
    return filtered


def detect_attack_chain(
    events: list,
    alerts: Optional[List[Dict]] = None,
    min_stages: int = 3,
    window_minutes: Optional[int] = DEFAULT_CORRELATION_WINDOW_MINUTES,
) -> List[Dict]:
    """ATTACK_CHAIN - one entity is behind alerts spanning >= ``min_stages`` stages.

    Phase 3B: the pairwise filter is replaced by the exact frequency-counter
    filter; all grouping, ordering, evidence assembly and ID derivation are
    unchanged. The original implementation remains as ``_detect_attack_chain_pairwise``.
    """
    if not alerts:
        return []
    by_entity: Dict[tuple, List[Dict]] = defaultdict(list)
    for a in alerts:
        if a.get("alert_type") == "ATTACK_CHAIN":
            continue
        tactic = (a.get("mitre_attack") or {}).get("tactic", "")
        if tactic not in _STAGES:
            continue
        for kind, canon in (("source_ip", _canonical_ip), ("username", _canonical_user),
                            ("hostname", _canonical_host)):
            value = canon(a.get(kind))
            if value:
                by_entity[(kind, value)].append(a)
    out: List[Dict] = []
    seen = set()
    for (kind, ent), group in by_entity.items():
        if _USE_INDEXED_FILTER:
            group = _filter_group_indexed(group, window_minutes)
        else:
            group = _filter_group_pairwise(group, window_minutes)
        stages = []
        for a in group:
            st = _STAGES[a["mitre_attack"]["tactic"]]
            if st not in stages:
                stages.append(st)
        if len(stages) < min_stages:
            continue
        sig = tuple(sorted(a.get("alert_id", "") for a in group))
        if sig in seen:
            continue
        seen.add(sig)
        alert = _make_alert(
            alert_type="ATTACK_CHAIN", name="Multi-Stage Attack Chain Detected", severity="CRITICAL", confidence=65,
            description=f"{kind.replace('_', ' ')} {ent} is associated with alerts spanning {len(stages)} stages: {' → '.join(stages)}",
            rationale=f"Alerts from {len(group)} detections point at the same {kind.replace('_', ' ')}, and cover {len(stages)} distinct "
                      "ATT&CK tactics - a pattern of coordinated activity rather than an isolated event.",
            recommendation="Treat as an active incident: isolate the entity, preserve evidence, and review all linked alerts together.",
            mitre_attack={"id": "Multiple", "name": "Multi-Stage Attack", "tactic": "Multiple", "url": "https://attack.mitre.org/"},
            evidence_events=[], **{kind: ent},
        )
        alert["evidence"] = [e for a in group[:6] for e in (a.get("evidence") or [])[:2]][:10]
        alert["evidence_count"] = len(alert["evidence"])
        alert["linked_alert_ids"] = [a.get("alert_id") for a in group]
        attach_derived_incomplete_identity(alert)
        out.append(alert)
    return out
