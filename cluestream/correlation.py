"""
CLUESTREAM — Correlation Engine
Correlates alerts into incidents using entity relationships,
attack stage, MITRE technique, and temporal proximity.
Produces deterministic incidents — no arbitrary time-window grouping.
"""
from __future__ import annotations

import hashlib
import ipaddress
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from .core.constants import PRIORITY_RANK, SEVERITY_RANK
from . import correlation_cache

# Explicit correlation window (minutes). Alerts whose timestamps are more than
# this far apart are not merged even if they share an entity. Alerts with no
# usable timestamp are still correlated by entity (documented limitation).
DEFAULT_CORRELATION_WINDOW_MINUTES = 60


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _ts(alert: Dict) -> Optional[datetime]:
    stamp = alert.get("first_seen") or alert.get("timestamp")
    if not stamp:
        return None
    try:
        s = str(stamp)
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _all_timestamps(alert: Dict) -> List[datetime]:
    """Parse every usable timestamp of an alert, normalising naive values to UTC.

    Phase 3A: the parsing result is cached under an immutable key with the exact
    same normalization; callers still receive a fresh list.
    """
    return list(correlation_cache.parsed_timestamps(alert))


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _sev_rank(sev: str) -> int:
    return SEVERITY_RANK.get(str(sev).upper(), 0)


def _make_incident_id(*parts) -> str:
    h = hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:12].upper()
    return f"INC-{h}"


# Compared case-insensitively: a placeholder in mixed case must not be treated
# as a real entity (the previous case-sensitive tuple allowed that).
_NON_ENTITIES = frozenset(
    x.casefold() for x in
    ("none", "unknown", "", "127.0.0.1", "::1", "0.0.0.0", "-", "localhost",
     "0:0:0:0:0:0:0:1", "::ffff:127.0.0.1", "n/a", "null")
)


def _is_placeholder(value: Any) -> bool:
    return not value or str(value).strip().casefold() in _NON_ENTITIES


def _canonical_ip(value: Any) -> Optional[str]:
    """Canonicalise a valid IP (IPv4 or IPv6); never guess from arbitrary text."""
    if _is_placeholder(value):
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except (ValueError, TypeError):
        return None


def _canonical_host(value: Any) -> Optional[str]:
    """DNS hostnames are case-insensitive; a trailing dot is not significant."""
    if _is_placeholder(value):
        return None
    host = str(value).strip().lower().rstrip(".")
    return host or None


def _canonical_user(value: Any) -> Optional[str]:
    """Preserve username case (Linux accounts are case-sensitive); strip only whitespace."""
    if _is_placeholder(value):
        return None
    user = str(value).strip()
    return user or None


def _collect_entity(alert: Dict, key: str) -> Set[str]:
    val = alert.get(key)
    if key in ("source_ip", "dest_ip"):
        canonical = _canonical_ip(val)
        return {canonical} if canonical else set()
    if key in ("username", "successful_username", "targeted_accounts"):
        canonical = _canonical_user(val)
        return {canonical} if canonical else set()
    if key == "hostname":
        canonical = _canonical_host(val)
        return {canonical} if canonical else set()
    if _is_placeholder(val):
        return set()
    return {str(val).strip()}


def _entity_set(alert: Dict) -> Tuple[frozenset, frozenset, frozenset]:
    """Return (source/destination IPs, users, hosts) for overlap computation.

    IPs are canonicalised; hostnames lowercased; usernames kept as-is.  Only
    valid IP literals enter the IP set - arbitrary text is never coerced into
    an IP identity. Phase 3A caches the result under an immutable canonical key.
    """
    return correlation_cache.entity_set(correlation_cache.entity_key(alert))


def _identity_for(alert: Dict) -> Tuple[frozenset, frozenset]:
    """Strong identities (users, hosts) used to reject weak IP-only matches."""
    _, users, hosts = _entity_set(alert)
    return users, hosts


def _identity_conflict(a_users: Set[str], a_hosts: Set[str],
                       b_users: Set[str], b_hosts: Set[str]) -> bool:
    """A shared IP alone is not proof of one incident.

    Two alerts are treated as conflicting when they both name a user, those
    users differ, and they share no host.  Different users behind one NAT/VPN
    IP therefore stay separate; a shared user or a shared host remains a
    defensible relationship.
    """
    if a_users and b_users and not (a_users & b_users) and not (a_hosts & b_hosts):
        return True
    return False


def _within_window(a: Dict, b: Dict, window_minutes: Optional[int]) -> bool:
    """Explicit, configurable temporal bound. Missing timestamps are tolerated."""
    if window_minutes is None:
        return True
    a_times, b_times = _all_timestamps(a), _all_timestamps(b)
    if not a_times or not b_times:
        return True
    # Interval gap: zero when the alerts' time spans overlap.
    gap = max(min(a_times) - max(b_times), min(b_times) - max(a_times))
    gap = max(gap, timedelta(0))
    return gap.total_seconds() <= max(0, window_minutes) * 60


TACTIC_TO_STAGE = {
    "Reconnaissance":       "Reconnaissance",
    "Resource Development": "Reconnaissance",
    "Initial Access":       "Initial Access",
    "Execution":            "Execution",
    "Persistence":          "Persistence",
    "Privilege Escalation": "Privilege Escalation",
    "Defense Evasion":      "Execution",
    "Credential Access":    "Credential Access",
    "Discovery":            "Discovery",
    "Lateral Movement":     "Lateral Movement",
    "Collection":           "Collection",
    "Command and Control":  "Lateral Movement",
    "Exfiltration":         "Exfiltration",
    "Impact":               "Impact",
}


def _alert_stage(alert: Dict) -> str:
    tactic = (alert.get("mitre_attack") or {}).get("tactic", "")
    return TACTIC_TO_STAGE.get(tactic, "Unknown")


ALERT_TYPE_PRIORITY = {
    # P1
    "ATTACK_CHAIN":           "P1",
    "AD_PRIVILEGE_ESCALATION": "P1",
    "WEBSHELL":               "P1",
    "CLOUD_PERSISTENCE":      "P1",
    "COMMAND_INJECTION":      "P1",
    # P2
    "AUTH_FAILURES_THEN_SUCCESS": "P2",
    "KERBEROASTING":          "P2",
    "ASREP_ROASTING":         "P2",
    "S4U_ABUSE":              "P2",
    "LATERAL_MOVEMENT":       "P2",
    "PASS_THE_HASH":          "P2",
    "BEACONING":              "P2",
    "DNS_TUNNELING":          "P2",
    "LARGE_DATA_EXFIL":       "P2",
    "EVENT_LOG_CLEARED":      "P2",
    "SYSMON_SUSPICIOUS_PROCESS": "P2",
    "IMPOSSIBLE_TRAVEL":      "P2",
    # P3
    "AUTH_BRUTE_FORCE":       "P3",
    "MULTI_ACCOUNT_FAILURES": "P3",
    "SQL_INJECTION":          "P3",
    "DIRECTORY_TRAVERSAL":    "P3",
    "PORT_SCAN":              "P3",
    "WEB_RECONNAISSANCE":     "P3",
    "CLOUD_BRUTE_FORCE":      "P3",
    "VPN_BRUTE_FORCE":        "P3",
    "HTTP_BRUTE_FORCE":       "P3",
    # P4
    "WHOAMI_EXECUTION":       "P4",
    "USB_INSERTION":          "P4",
    "ACCOUNT_CREATED":        "P4",
    "ACCOUNT_DELETED":        "P4",
    "POWERSHELL_EXECUTION":   "P4",
}


def _assign_priority(alert: Dict) -> str:
    atype = alert.get("alert_type", "")
    if atype in ALERT_TYPE_PRIORITY:
        return ALERT_TYPE_PRIORITY[atype]
    sev = str(alert.get("severity", "")).upper()
    return {"CRITICAL": "P1", "HIGH": "P2", "MEDIUM": "P3"}.get(sev, "P4")


INCIDENT_TITLES = {
    "ATTACK_CHAIN":               "Multi-Stage Attack Campaign",
    "AUTH_FAILURES_THEN_SUCCESS": "Successful Brute-Force Attack",
    "AUTH_BRUTE_FORCE":           "Authentication Brute-Force Campaign",
    "MULTI_ACCOUNT_FAILURES":     "Password Spray Campaign",
    "KERBEROASTING":              "Kerberoasting Attack",
    "ASREP_ROASTING":             "AS-REP Roasting Attack",
    "AD_PRIVILEGE_ESCALATION":    "Active Directory Privilege Escalation",
    "CLOUD_PERSISTENCE":          "Cloud Account Persistence",
    "CLOUD_BRUTE_FORCE":          "Cloud Console Brute-Force",
    "DNS_TUNNELING":              "DNS Tunneling — C2 or Exfiltration",
    "LARGE_DATA_EXFIL":           "Data Exfiltration — Large Transfer",
    "SQL_INJECTION":              "SQL Injection Attack",
    "COMMAND_INJECTION":          "OS Command Injection Attack",
    "WEBSHELL":                   "Webshell Deployment",
    "PORT_SCAN":                  "Network Reconnaissance — Port Scan",
    "EVENT_LOG_CLEARED":          "Defense Evasion — Log Clearing",
    "IMPOSSIBLE_TRAVEL":          "Anomalous Authentication — Impossible Travel",
}


INCIDENT_RECOMMENDATIONS = {
    "P1": [
        "Initiate immediate incident response procedures",
        "Isolate affected hosts from the network",
        "Preserve forensic evidence (memory dumps, disk images)",
        "Reset all potentially compromised credentials",
        "Engage senior SOC analyst and CISO notification chain",
        "Activate CSIRT if available",
    ],
    "P2": [
        "Prioritize investigation within 1 hour",
        "Block attacker infrastructure at firewall/perimeter",
        "Review all activity from affected accounts and IPs",
        "Collect relevant logs for forensic analysis",
        "Consider host isolation pending investigation",
    ],
    "P3": [
        "Schedule investigation within 4 hours",
        "Block or rate-limit suspicious source IPs",
        "Review affected account activity",
        "Update detection signatures",
        "Document findings in ticketing system",
    ],
    "P4": [
        "Review during normal business hours",
        "Verify if activity is authorized",
        "Update monitoring rules if false positive",
        "Document in security log",
    ],
}


# ─── Correlation Logic ───────────────────────────────────────────────────────

class IncidentCorrelator:
    """
    Groups related alerts into incidents based on:
    1. Shared source IP
    2. Shared username
    3. Shared hostname
    4. MITRE technique overlap
    5. Alert type semantic groups (attack chains)

    Produces deterministic, evidence-traced incidents.
    """

    def __init__(self, window_minutes: Optional[int] = DEFAULT_CORRELATION_WINDOW_MINUTES):
        self.window_minutes = window_minutes

    def correlate(self, alerts: List[Dict]) -> List[Dict]:
        if not alerts:
            return []

        # Build alert clusters
        clusters = self._cluster_alerts(alerts)

        # Build incidents from clusters
        incidents = []
        for cluster in clusters:
            incident = self._build_incident(cluster)
            incidents.append(incident)

        # Sort by priority then severity
        incidents.sort(key=lambda i: (
            -PRIORITY_RANK.get(i.get("priority", "P4"), 0),
            -_sev_rank(i.get("severity", "LOW")),
        ))

        return incidents

    def _cluster_alerts(self, alerts: List[Dict]) -> List[List[Dict]]:
        """Union-Find clustering with entity, identity-conflict and time guards.

        Source and destination IPs are kept distinct: a shared destination (for
        example a public web server or DNS resolver) is not by itself evidence
        that two alerts belong to the same incident.
        """
        n = len(alerts)
        parent = list(range(n))
        identities = [_identity_for(a) for a in alerts]
        # Aggregated identities per union-find root (updated on every merge).
        cluster_users = [set(u) for u, _ in identities]
        cluster_hosts = [set(h) for _, h in identities]

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(x, y) -> bool:
            """Union two alerts only when the relationship is defensible."""
            if not _within_window(alerts[x], alerts[y], self.window_minutes):
                return False
            ux, hx = identities[x]
            uy, hy = identities[y]
            if _identity_conflict(ux, hx, uy, hy):
                return False
            # Also reject a merge when either cluster already contains a
            # conflicting user identity (prevents transitive NAT merging).
            rx, ry = find(x), find(y)
            if rx != ry:
                if _identity_conflict(cluster_users[rx], cluster_hosts[rx],
                                      cluster_users[ry], cluster_hosts[ry]):
                    return False
                parent[rx] = ry
                cluster_users[ry] |= cluster_users[rx]
                cluster_hosts[ry] |= cluster_hosts[rx]
            return True

        # Entity maps: source and destination IPs are separate.
        src_ip_map: Dict[str, List[int]] = defaultdict(list)
        dst_ip_map: Dict[str, List[int]] = defaultdict(list)
        user_map:   Dict[str, List[int]] = defaultdict(list)
        host_map:   Dict[str, List[int]] = defaultdict(list)

        for i, alert in enumerate(alerts):
            for v in _collect_entity(alert, "source_ip"):
                src_ip_map[v].append(i)
            for v in _collect_entity(alert, "dest_ip"):
                dst_ip_map[v].append(i)
            _, users, hosts = _entity_set(alert)
            for v in users:
                user_map[v].append(i)
            for v in hosts:
                host_map[v].append(i)

        # Strong relationships: shared user or host.
        for entity_map in (user_map, host_map):
            for indices in entity_map.values():
                for j in range(1, len(indices)):
                    union(indices[0], indices[j])

        # Shared source IP is a weaker relationship, guarded by identity/time.
        for indices in src_ip_map.values():
            for j in range(1, len(indices)):
                union(indices[0], indices[j])

        # A shared destination IP only corroborates an existing relationship
        # (shared user or host); it never creates one on its own.
        for indices in dst_ip_map.values():
            for j in range(1, len(indices)):
                a, b = indices[0], indices[j]
                if identities[a][0] & identities[b][0] or identities[a][1] & identities[b][1]:
                    union(a, b)

        # Group by root
        groups: Dict[int, List[int]] = defaultdict(list)
        for i in range(n):
            groups[find(i)].append(i)

        return [[alerts[i] for i in idxs] for idxs in groups.values()]

    def _build_incident(self, alerts: List[Dict]) -> Dict[str, Any]:
        """Construct a fully evidenced incident from a cluster of alerts."""
        # Determine lead alert (highest severity/priority).  The alert ID is a
        # deterministic tie-break so reordering identical input cannot change
        # the incident identity.
        lead = max(alerts, key=lambda a: (
            _sev_rank(a.get("severity", "LOW")),
            PRIORITY_RANK.get(_assign_priority(a), 0),
            _safe_float(a.get("confidence", 0)),
            str(a.get("alert_id", "")),
        ))

        lead_type = lead.get("alert_type", "")
        priority = _assign_priority(lead)
        severity = lead.get("severity", "MEDIUM")

        # Collect all entities
        all_ips:   Set[str] = set()
        all_users: Set[str] = set()
        all_hosts: Set[str] = set()
        # Deterministic technique summary: when several alerts share an ID,
        # choose the lexicographically smallest (name, tactic) rather than the
        # first one encountered (which depended on input order).
        tech_values: Dict[str, Tuple[str, str]] = {}

        # Phase 3A/performance: canonical entity sets are immutable for a given
        # alert.  Compute them exactly once and reuse them below; previously the
        # grouping-basis loops recomputed ``entity_key`` (including sorting the
        # full targeted_accounts/affected_hosts lists) for every user/host of
        # every alert, which was quadratic on dense logs.
        entity_sets = [_entity_set(alert) for alert in alerts]

        timestamps = []
        evidence_count = 0

        for alert, (ips, users, hosts) in zip(alerts, entity_sets):
            all_ips.update(ips)
            all_users.update(users)
            all_hosts.update(hosts)

            mitre = alert.get("mitre_attack") or {}
            tid = mitre.get("id")
            if tid:
                value = (str(mitre.get("name", "")), str(mitre.get("tactic", "")))
                if tid not in tech_values or value < tech_values[tid]:
                    tech_values[tid] = value

            timestamps.extend(_all_timestamps(alert))
            evidence_count += _safe_int(
                alert.get("evidence_count", len(alert.get("evidence") or [])), 0
            )

        all_techs = [
            {"id": tid, "name": value[0], "tactic": value[1]}
            for tid, value in sorted(tech_values.items())
        ]

        first_seen = min(timestamps).isoformat() if timestamps else None
        last_seen  = max(timestamps).isoformat() if timestamps else None
        duration   = None
        if timestamps:
            duration = (max(timestamps) - min(timestamps)).total_seconds()

        attack_stage = _alert_stage(lead)

        # Determine title
        title = INCIDENT_TITLES.get(
            lead_type,
            f"Security Incident — {lead_type.replace('_', ' ').title()}"
        )

        # Entity context suffix
        if all_ips:
            # Deterministic selection: `all_ips` is a set, and next(iter(set))
            # varies with PYTHONHASHSEED across fresh processes, making incident
            # titles non-reproducible. Sorted minimum is stable and documented.
            title += f" from {sorted(all_ips)[0]}"

        # CLUESTREAM fix (AUD-DET-06): include all hosts/entities and all alert
        # IDs in the identity hash; a two-element prefix could collide for
        # distinct clusters.  Values are sorted, so input order is irrelevant.
        incident_id = _make_incident_id(
            lead_type,
            sorted(all_ips),
            sorted(all_users),
            sorted(all_hosts),
            sorted(str(a.get("alert_id", "")) for a in alerts),
            first_seen or "",
        )

        confidence = max((_safe_float(a.get("confidence", 0)) for a in alerts), default=0.0)

        # AUD-INC-01: explain the grouping instead of presenting an entity
        # collection as self-evident. A shared IP is never listed as sufficient.
        shared_users = sorted(u for u in all_users
                              if sum(u in users for _, users, _ in entity_sets) > 1)
        shared_hosts = sorted(h for h in all_hosts
                              if sum(h in hosts for _, _, hosts in entity_sets) > 1)
        grouping_basis = {
            "shared_identities": shared_users[:10],
            "shared_hosts": shared_hosts[:10],
            "shared_source_ips_note": ("A shared source IP alone is not treated as proof of one "
                                       "incident; it may represent NAT, proxy or shared infrastructure."),
            "temporal_window_minutes": self.window_minutes,
            "alert_ids": sorted(str(a.get("alert_id", "")) for a in alerts),
        }

        # Phase 3C: one deterministic severity/alert-id ordering is reused for
        # both the summary list and the ranked list (identical keys previously).
        ordered_alerts = sorted(alerts, key=lambda x: (-_sev_rank(x.get("severity", "LOW")),
                                                      str(x.get("alert_id", ""))))
        # Produce a compact alert summary list (to avoid huge nested JSON)
        alert_summaries = []
        for a in ordered_alerts:
            alert_summaries.append({
                "alert_id":   a.get("alert_id", ""),
                "alert_type": a.get("alert_type", ""),
                "name":       a.get("name", ""),
                "severity":   a.get("severity", ""),
                "confidence": a.get("confidence", 0),
                "timestamp":  a.get("timestamp"),
                "source_ip":  a.get("source_ip"),
                "username":   a.get("username"),
            })

        stages = sorted({t["tactic"] for t in all_techs if t.get("tactic")})

        def _timeline_key(entry: Dict) -> Tuple[int, datetime, str]:
            times = _all_timestamps({"timestamp": entry.get("timestamp")})
            # Missing/invalid timestamps sort last, without comparing str to datetime.
            return ((0, times[0], str(entry.get("alert_id", ""))) if times
                    else (1, datetime.max.replace(tzinfo=timezone.utc), str(entry.get("alert_id", ""))))

        timeline = sorted(
            ({"alert_id": a.get("alert_id", ""), "timestamp": a.get("timestamp"),
              "alert_type": a.get("alert_type"), "name": a.get("name"),
              "severity": a.get("severity"), "source_ip": a.get("source_ip"),
              "username": a.get("username")}
             for a in alerts),
            key=_timeline_key)
        ranked_alerts = ordered_alerts
        sev_score = round(min(100.0, sum(
            {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 12, "LOW": 4}.get(
                str(a.get("severity", "")).upper(), 2
            ) * (1.0 if i == 0 else 0.5)
            for i, a in enumerate(ranked_alerts)
        )), 1)
        # corroboration: independent detections from different tactics make a coincidence less likely
        # CLUESTREAM fix (AUD-DET-03): corroboration must never reduce confidence.
        # Clamp both terms at zero (0 tactics previously produced a -5 penalty).
        corr_conf = round(min(99.0, confidence + 5 * min(max(0, len(alerts) - 1), 3)
                              + 5 * min(max(0, len(stages) - 1), 2)), 1) if alerts else confidence
        incident = {
            "incident_id":      incident_id,
            "title":            title,
            "priority":         priority,
            "severity":         severity,
            "status":           "Open",
            "first_seen":       first_seen,
            "last_seen":        last_seen,
            "duration_secs":    round(duration, 1) if duration is not None else None,
            "alert_count":      len(alerts),
            "alerts":           alert_summaries,
            "affected_hosts":   sorted(all_hosts),
            "affected_users":   sorted(all_users),
            "source_ips":       sorted(all_ips),
            "mitre_techniques": all_techs,
            "attack_stage":     attack_stage,
            "description":      self._describe_incident(lead, alerts),
            "recommendations":  INCIDENT_RECOMMENDATIONS.get(priority, []),
            "confidence":       round(confidence, 1),
            "evidence_count":   evidence_count,
            "severity_score":   sev_score,
            "correlation_confidence": corr_conf,
            "grouping_basis":   grouping_basis,
            "tactics":          stages,
            "timeline":         timeline,
            "campaign":         len(all_hosts) >= 3,
        }

        return incident

    def _describe_incident(self, lead: Dict, alerts: List[Dict]) -> str:
        atype = lead.get("alert_type", "")
        sev   = lead.get("severity", "")
        types = set(a.get("alert_type") for a in alerts)

        desc = f"{sev} severity security incident involving {len(alerts)} related alert(s). "
        desc += f"Primary detection: {atype.replace('_', ' ').title()}. "
        if len(types) > 1:
            other = types - {atype}
            desc += f"Related: {', '.join(t.replace('_', ' ').title() for t in sorted(other)[:3])}."
        return desc


def correlate_incidents(
    alerts: List[Dict],
    window_minutes: Optional[int] = DEFAULT_CORRELATION_WINDOW_MINUTES,
) -> List[Dict]:
    """Entry point for incident correlation.

    ``window_minutes`` is the explicit correlation window: alerts further apart
    in time are not merged.  ``None`` disables the temporal bound.
    """
    return IncidentCorrelator(window_minutes=window_minutes).correlate(alerts)
