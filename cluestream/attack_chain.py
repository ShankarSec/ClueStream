"""
CLUESTREAM — Attack Chain Reconstructor
Maps correlated alerts and incidents to ATT&CK kill-chain stages.
Every stage is classified as: Observed / Suspected / Unknown
with supporting evidence and confidence scores.
"""
from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .core.constants import ATTACK_CHAIN_STAGES, EVIDENCE_NOT_OBSERVED


# ─── Tactic → Stage mapping ───────────────────────────────────────────────────
# MITRE ATT&CK tactics mapped to kill-chain stages.
# Note: T1110 (Brute Force) is a Credential Access technique (TA0006),
# even though its *outcome* is often Initial Access.

TACTIC_STAGE_MAP: Dict[str, str] = {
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

# Fallback mapping for alerts without a MITRE tactic.
# Only used when the alert has no `mitre_attack.tactic` field.
ALERT_TYPE_STAGE_MAP: Dict[str, str] = {
    # Reconnaissance
    "PORT_SCAN":               "Reconnaissance",
    "WEB_RECONNAISSANCE":      "Reconnaissance",
    "DNS_TUNNELING":           "Lateral Movement",
    # Initial Access
    "MULTI_ACCOUNT_FAILURES":  "Initial Access",
    "AUTH_FAILURES_THEN_SUCCESS": "Initial Access",
    "HTTP_BRUTE_FORCE":        "Initial Access",
    "SQL_INJECTION":           "Initial Access",
    "COMMAND_INJECTION":       "Initial Access",
    "DIRECTORY_TRAVERSAL":     "Initial Access",
    "VPN_BRUTE_FORCE":         "Initial Access",
    "CLOUD_BRUTE_FORCE":       "Initial Access",
    # Credential Access (T1110 family)
    "AUTH_BRUTE_FORCE":        "Credential Access",
    "KERBEROASTING":           "Credential Access",
    "ASREP_ROASTING":          "Credential Access",
    # Execution
    "POWERSHELL_EXECUTION":    "Execution",
    "SYSMON_SUSPICIOUS_PROCESS": "Execution",
    "WEBSHELL":                "Execution",
    "EVENT_LOG_CLEARED":       "Execution",
    # Persistence
    "ACCOUNT_CREATED":         "Persistence",
    "CLOUD_PERSISTENCE":       "Persistence",
    # Privilege Escalation
    "AD_PRIVILEGE_ESCALATION": "Privilege Escalation",
    "S4U_ABUSE":               "Privilege Escalation",
    # Discovery
    "WHOAMI_EXECUTION":        "Discovery",
    # Lateral Movement
    "IMPOSSIBLE_TRAVEL":       "Lateral Movement",
    # Exfiltration
    "LARGE_DATA_EXFIL":        "Exfiltration",
    "USB_INSERTION":           "Exfiltration",
    # Impact
    "ACCOUNT_DELETED":         "Impact",
}

def _chain_id(*parts) -> str:
    """Deterministic chain ID. All identity parts are sorted by the callers."""
    h = hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:12].upper()
    return f"CHAIN-{h}"


def _evidence_key(ev: Dict) -> str:
    """Stable identity for one source observation (duplicate events count once)."""
    for key in ("evidence_id", "event_id", "raw_sha256"):
        val = ev.get(key)
        if val:
            return f"{key}:{val}"
    src = ev.get("source_file") or ""
    line = ev.get("line_number") or ev.get("source_record_number") or ""
    return f"loc:{src}:{line}" if (src or line) else "raw:" + hashlib.sha256(
        str(ev.get("raw_line") or ev.get("raw") or "").encode()).hexdigest()[:16]


def _alert_time(a: Dict) -> Optional[datetime]:
    raw = a.get("first_seen") or a.get("timestamp")
    if not raw:
        return None
    try:
        text = str(raw)
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _source_name(a: Dict) -> str:
    for ev in (a.get("evidence") or [])[:1]:
        if isinstance(ev, dict) and ev.get("source_file"):
            return str(ev["source_file"])
    return ""


def _relationship(a: Dict, b: Dict) -> Optional[Dict]:
    """Explain one defensible relationship between two alerts.

    A shared source IP alone is explicitly NOT sufficient evidence: it can be
    NAT, a proxy or shared infrastructure. Strong signals are a shared identity,
    host, session or process lineage; IP/time are only supporting signals.
    """
    def _v(d, *keys):
        for k in keys:
            val = d.get(k)
            if val not in (None, "", "unknown", "None"):
                return str(val)
        return ""

    strong: List[Tuple[str, str]] = []
    a_host, b_host = _v(a, "hostname"), _v(b, "hostname")
    if a_host and a_host == b_host:
        strong.append(("same_host", a_host))
    a_user = _v(a, "username", "successful_username")
    b_user = _v(b, "username", "successful_username")
    if a_user and a_user == b_user:
        strong.append(("same_identity", a_user))
    for key in ("session_id", "session"):
        av, bv = _v(a, key), _v(b, key)
        if av and av == bv:
            strong.append(("same_session", av))
            break
    a_proc = _v(a, "parent_process", "parent_image")
    b_proc = _v(b, "process_name", "image", "process")
    if a_proc and b_proc and (a_proc == b_proc or a_proc.endswith("/" + b_proc)):
        strong.append(("process_lineage", a_proc))
    if not strong:
        return None

    ta, tb = _alert_time(a), _alert_time(b)
    gap = abs((ta - tb).total_seconds()) if (ta and tb) else None
    ip = _v(a, "source_ip")
    support = []
    if ip and ip == _v(b, "source_ip"):
        support.append("shared source IP (weak; corroborating only)")
    if gap is not None and gap <= 3600:
        support.append(f"temporal distance {int(gap)}s (weak; corroborating only)")
    rule = strong[0][0]
    strength = {"same_identity": 85, "same_host": 80, "same_session": 90,
                "process_lineage": 75}[rule]
    if len(strong) > 1:
        strength = min(100, strength + 5 * (len(strong) - 1))
    if support:
        strength = min(100, strength + 5 * len(support))
    return {
        "from_alert": a.get("alert_id", ""),
        "to_alert": b.get("alert_id", ""),
        "relationship_type": rule,
        "shared_identifier": strong[0][1],
        "correlation_rule": f"{rule} (strong) + corroborating signals",
        "temporal_distance_seconds": gap,
        "supporting_evidence": support,
        "confidence": strength,
        "reason": (f"{rule.replace('_', ' ')} on '{strong[0][1]}'"
                   + ("; " + ", ".join(support) if support else "")),
        "direct": True,
    }


def _rel_strong_keys(alert: Dict) -> set:
    """Strong-signal keys that can make ``_relationship`` return an edge.

    Mirrors the four strong checks in ``_relationship`` (host, identity,
    session, process lineage). A shared source IP or time gap alone is only a
    weak *supporting* signal and never creates an edge, so it is deliberately
    not an indexing key. Process lineage is keyed by the final path component
    so that both ``a == b`` and ``a.endswith('/' + b)`` are covered.
    """
    def _v(d, *keys):
        for k in keys:
            val = d.get(k)
            if val not in (None, "", "unknown", "None"):
                return str(val)
        return ""

    keys = set()
    host = _v(alert, "hostname")
    if host:
        keys.add(("host", host))
    user = _v(alert, "username", "successful_username")
    if user:
        keys.add(("user", user))
    for k in ("session_id", "session"):
        val = _v(alert, k)
        if val:
            keys.add(("session", val))
            break
    parent = _v(alert, "parent_process", "parent_image")
    child = _v(alert, "process_name", "image", "process")
    if parent:
        keys.add(("proc", parent.rsplit("/", 1)[-1]))
    if child:
        keys.add(("proc", child.rsplit("/", 1)[-1]))
    return keys


def _build_relationships(alerts: List[Dict]) -> List[Dict]:
    """Deterministic, explainable edges. Shared IP alone never creates an edge.

    A full O(n^2) pairwise scan made this stage dominate runtime for large
    alert sets (tens of thousands of alerts per investigation). Only pairs that
    share at least one *strong* signal can produce an edge, so we index alerts
    by those signals and compare just the candidate pairs. ``_relationship`` is
    still the single source of truth for whether an edge exists and for its
    content, so results are identical to the original all-pairs loop.
    """
    out: List[Dict] = []
    by_key: Dict[tuple, List[int]] = defaultdict(list)
    for i, alert in enumerate(alerts):
        for key in _rel_strong_keys(alert):
            by_key[key].append(i)
    pairs = set()
    for idxs in by_key.values():
        if len(idxs) < 2:
            continue
        # Within one key group every pair is a candidate; store with i<j so the
        # directional process-lineage check keeps its original ordering.
        for ii in range(len(idxs)):
            a = idxs[ii]
            for jj in range(ii + 1, len(idxs)):
                b = idxs[jj]
                pairs.add((a, b) if a < b else (b, a))
    for i, j in pairs:
        rel = _relationship(alerts[i], alerts[j])
        if rel:
            out.append(rel)
    out.sort(key=lambda r: (r["from_alert"], r["to_alert"], r["relationship_type"]))
    return out


def _evidence_summary(alerts: List[Dict], relationships: List[Dict]) -> Dict[str, Any]:
    """Separate coverage, relationship confidence and chain confidence."""
    keys = set()
    sources = set()
    for a in alerts:
        for ev in (a.get("evidence") or []):
            if isinstance(ev, dict):
                keys.add(_evidence_key(ev))
                if ev.get("source_file"):
                    sources.add(str(ev["source_file"]))
        if not (a.get("evidence") or []):
            keys.add("alert:" + str(a.get("alert_id", "")))
        src_name = _source_name(a)
        if src_name:
            sources.add(src_name)
    n_distinct = max(1, len(keys))
    coverage = round(min(100.0, 100.0 * n_distinct / max(1, len(alerts))), 1)
    rel_conf = (round(sum(r["confidence"] for r in relationships) / len(relationships), 1)
                if relationships else 50.0)
    # Independent supporting sources raise confidence; repeated copies of the
    # same event do not (each key is counted once above).
    source_bonus = min(20.0, 5.0 * (len(sources) - 1)) if len(sources) > 1 else 0.0
    rel_bonus = (rel_conf - 50.0) / 5.0 if relationships else 0.0
    chain_conf = round(min(100.0, 50.0 + source_bonus + rel_bonus + coverage / 10.0), 1)
    return {
        "distinct_events": len(keys),
        "distinct_sources": len(sources),
        "evidence_coverage_pct": coverage,
        "relationship_confidence": rel_conf,
        "chain_confidence": chain_conf,
        "confidence_basis": (
            f"50 base + {source_bonus:.0f} independent sources + {rel_bonus:.0f} relationship "
            f"quality + {coverage / 10.0:.1f} evidence coverage; duplicate events counted once"),
    }


def _resolve_stage(alert: Dict) -> Optional[str]:
    """
    Determine the kill-chain stage for an alert.
    Priority: MITRE tactic (authoritative) → alert type (fallback).
    """
    tactic = (alert.get("mitre_attack") or {}).get("tactic", "")
    atype = alert.get("alert_type", "")

    # MITRE tactic is the source of truth when available
    if tactic and tactic in TACTIC_STAGE_MAP:
        return TACTIC_STAGE_MAP[tactic]

    # Fallback to alert type mapping
    if atype and atype in ALERT_TYPE_STAGE_MAP:
        return ALERT_TYPE_STAGE_MAP[atype]

    return None


def _build_stage(
    stage_name: str,
    matching_alerts: List[Dict],
    status: Optional[str] = None,
) -> Dict[str, Any]:
    # Determine status: explicit > inferred from evidence
    if status is None:
        status = "Observed" if matching_alerts else "Unknown"

    if status == "Unknown":
        return {
            "stage_name":  stage_name,
            "status":      "Unknown",
            "confidence":  0.0,
            "evidence":    [],
            "techniques":  [],
            "alerts":      [],
            "description": EVIDENCE_NOT_OBSERVED,
        }

    techniques: List[Dict] = []
    seen_techs: set = set()
    evidence: List[Dict] = []
    alert_ids: List[str] = []

    for alert in matching_alerts:
        aid = alert.get("alert_id", "")
        if aid:
            alert_ids.append(aid)

        mitre = alert.get("mitre_attack") or {}
        tid = mitre.get("id")
        if tid and tid not in seen_techs:
            seen_techs.add(tid)
            techniques.append({
                "id":     tid,
                "name":   mitre.get("name", ""),
                "tactic": mitre.get("tactic", ""),
            })

        for ev in (alert.get("evidence") or [])[:3]:
            evidence.append(ev)

    if matching_alerts:
        # AUD-CHAIN-01: deduplicate evidence before scoring. Several alerts
        # firing on the same source line are one observation, not four.
        ev_keys = set()
        for alert in matching_alerts:
            for ev in (alert.get("evidence") or []):
                ev_keys.add(_evidence_key(ev))
            if not (alert.get("evidence") or []):
                ev_keys.add("alert:" + str(alert.get("alert_id", "")))
        distinct = max(1, len(ev_keys))
        sev_rank = max(
            {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(
                str(a.get("severity", "LOW")).upper(), 0
            )
            for a in matching_alerts
        )
        # Deterministic: severity band + distinct-evidence breadth, not the
        # maximum of copied alert confidences.
        confidence = min(100.0, 40.0 + sev_rank * 10.0 + min(20.0, 5.0 * (distinct - 1)))
        max_sev = sev_rank
        basis = (f"{sev_rank * 10} severity + {min(20.0, 5.0 * (distinct - 1)):.0f} "
                 f"distinct evidence ({distinct}); {len(matching_alerts)} alert(s)")
        desc = (
            f"{len(matching_alerts)} alert(s) observed from {distinct} distinct observation(s): "
            + ", ".join(a.get("name", a.get("alert_type", "")) for a in matching_alerts[:3])
        )
    else:
        # Only an explicit indirect hint may mark a stage "Suspected"; position
        # between two observed stages is NOT evidence (AUD-CHAIN-02).
        confidence = 25.0 if status == "Suspected" else 0.0
        max_sev = 1
        basis = "explicit indirect hint only; no direct evidence" if status == "Suspected" else EVIDENCE_NOT_OBSERVED
        desc = ("Suspected — indirect evidence only (no direct event/detection)"
                if status == "Suspected" else EVIDENCE_NOT_OBSERVED)

    return {
        "stage_name":  stage_name,
        "status":      status,
        "confidence":  round(confidence, 1),
        "confidence_basis": basis,
        "evidence":    evidence[:5],
        "evidence_refs": sorted({_evidence_key(ev) for ev in evidence if isinstance(ev, dict)}),
        "direct_evidence": bool(matching_alerts),
        "techniques":  techniques,
        "alerts":      alert_ids,
        "description": desc,
        "severity":    {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW"}.get(max_sev, "LOW"),
    }


def _infer_suspected_stages(
    stages: List[Dict],
    alerts: Optional[List[Dict]] = None,
) -> List[Dict]:
    """AUD-CHAIN-02: no stage is inferred merely from its position.

    A stage is marked 'Suspected' only when an alert explicitly names it in a
    ``suspected_stages`` / ``inferred_stages`` field (indirect evidence from the
    detector). With no such hint every unobserved stage remains 'Unknown'.
    The historical name is kept for API compatibility.
    """
    hints: set = set()
    for alert in (alerts or []):
        for key in ("suspected_stages", "inferred_stages"):
            val = alert.get(key)
            if isinstance(val, str):
                hints.add(val.strip().lower())
            elif isinstance(val, (list, tuple, set)):
                hints.update(str(v).strip().lower() for v in val)
    if not hints:
        return stages
    for i, stage in enumerate(stages):
        if stage["status"] == "Unknown" and stage["stage_name"].strip().lower() in hints:
            stages[i] = _build_stage(stage["stage_name"], [], status="Suspected")
    return stages


def _build_hierarchy(stages: List[Dict], chain_alerts: List[Dict]) -> Dict[str, Any]:
    """Build the three-level chain hierarchy shared by global and incident chains.

    Level 1 = attack progression (observed/suspected stages), Level 2 = the
    important repeated events grouped under each stage, Level 3 = technical
    details with evidence references for each event.  Keeping this in one place
    guarantees the no-incident (global) path renders the same structure as the
    per-incident path instead of leaving an undefined ``hierarchy`` reference.
    """
    from .cognitive_engine import _build_entities_for_alerts, _clean, _extract_evidence_refs

    by_alert_id = {str(a.get("alert_id") or ""): a
                   for a in chain_alerts if a.get("alert_id")}
    level1_progression: List[Dict[str, Any]] = []
    for st in stages:
        if st.get("status") not in ("Observed", "Suspected"):
            continue
        stage_alerts = [by_alert_id[aid] for aid in (st.get("alerts") or [])
                        if aid in by_alert_id]
        # Group repeated alert types under this stage (Level 2)
        grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for sa in stage_alerts:
            grouped[str(sa.get("alert_type") or sa.get("name") or "ACTIVITY")].append(sa)
        level2_events: List[Dict[str, Any]] = []
        for atype, members in grouped.items():
            times = sorted(
                str(m.get("first_seen") or m.get("timestamp") or "")
                for m in members if (m.get("first_seen") or m.get("timestamp"))
            )
            tech_details: List[Dict[str, Any]] = []
            for m in members[:15]:
                mitre = m.get("mitre_attack") or {}
                tech_details.append({
                    "alert_id": str(m.get("alert_id") or ""),
                    "host": _clean(m.get("hostname")) or None,
                    "account": _clean(m.get("username") or m.get("successful_username")) or None,
                    "process": _clean(m.get("process") or (m.get("extra") or {}).get("process")) or None,
                    "source_ip": _clean(m.get("source_ip")) or None,
                    "dest_ip": _clean(m.get("dest_ip")) or None,
                    "timestamp": _clean(m.get("first_seen") or m.get("timestamp")) or None,
                    "detection": str(m.get("name") or atype),
                    "severity": str(m.get("severity") or "LOW").upper(),
                    "mitre_technique": (f"{mitre.get('id')} ({mitre.get('name')})"
                                        if mitre.get("id") else None),
                    "evidence_refs": _extract_evidence_refs(m, limit=5),
                })
            level2_events.append({
                "alert_type": atype,
                "name": str(members[0].get("name") or atype),
                "severity": str(members[0].get("severity") or "LOW").upper(),
                "occurrence_count": sum(int(m.get("occurrence_count") or 1) for m in members),
                "first_seen": times[0] if times else None,
                "last_seen": times[-1] if times else None,
                "technical_details": tech_details,
            })
        level1_progression.append({
            "stage_name": st["stage_name"],
            "status": st["status"],
            "primary_path": st["status"] == "Observed",
            "confidence": st["confidence"],
            "event_count": len(stage_alerts),
            "key_events": level2_events,
        })

    return {
        "level_1_progression": level1_progression,
        "entity_summary": _build_entities_for_alerts(chain_alerts),
    }


def reconstruct_attack_chains(
    alerts: List[Dict],
    incidents: Optional[List[Dict]] = None,
) -> List[Dict]:
    """
    Build attack chain object(s) from alerts.
    If incidents are provided, builds one chain per incident (filtered by
    incident's source IPs and timestamps). Otherwise builds one global chain.
    """
    if not alerts:
        return []

    incidents = incidents or []

    if incidents:
        # AUD-PERF-01: building one chain per incident used to rescan the entire
        # alert list for every incident (O(alerts x incidents)).  Large datasets
        # produce tens of thousands of both, which made this stage dominate the
        # runtime and memory.  Build lookup indexes once and reuse them; the
        # resulting incident_alerts are kept in the original alert order so the
        # chain content and IDs stay byte-for-byte identical.
        by_id = {a.get("alert_id"): a for a in alerts if a.get("alert_id") is not None}
        order = {a.get("alert_id"): i for i, a in enumerate(alerts)
                 if a.get("alert_id") is not None}
        by_ip: Dict[str, List[Dict]] = defaultdict(list)
        for a in alerts:
            ip = a.get("source_ip")
            if ip:
                by_ip[str(ip)].append(a)
        return [
            c for c in (
                _build_chain_for_incident(alerts, inc, by_id, order, by_ip)
                for inc in incidents
            ) if c
        ]
    else:
        return [_build_global_chain(alerts)]


def _build_global_chain(alerts: List[Dict]) -> Optional[Dict]:
    """Build a single global attack chain from all alerts."""
    stage_to_alerts: Dict[str, List[Dict]] = {s: [] for s in ATTACK_CHAIN_STAGES}

    for alert in alerts:
        stage = _resolve_stage(alert)
        if stage and stage in stage_to_alerts:
            stage_to_alerts[stage].append(alert)

    stages = []
    for stage_name in ATTACK_CHAIN_STAGES:
        stages.append(_build_stage(stage_name, stage_to_alerts[stage_name]))

    stages = _infer_suspected_stages(stages, alerts)

    observed_count = sum(1 for s in stages if s["status"] == "Observed")
    total_stages = len(ATTACK_CHAIN_STAGES)

    if observed_count == 0:
        return None

    relationships = _build_relationships(alerts)
    summary_data = _evidence_summary(alerts, relationships)
    observed_names = [s["stage_name"] for s in stages if s["status"] == "Observed"]
    suspected_names = [s["stage_name"] for s in stages if s["status"] == "Suspected"]
    chain_type = "multi_stage_attack" if observed_count >= 2 else "single_stage_observation"
    summary = (
        f"{'Reconstructed multi-stage attack' if observed_count >= 2 else 'Isolated single-stage activity'}"
        f" spanning {observed_count}/{total_stages} stages observed: " + " → ".join(observed_names)
    )
    if suspected_names:
        shown = suspected_names[:3]
        suffix = f" (+{len(suspected_names)-3} more)" if len(suspected_names) > 3 else ""
        summary += f" | Suspected (indirect evidence only): {', '.join(shown)}{suffix}"

    chain_id = _chain_id(
        "global",
        sorted(str(a.get("alert_id", "")) for a in alerts),
    )

    return {
        "chain_id":        chain_id,
        "incident_id":     None,
        "chain_type":      chain_type,
        "stages":          stages,
        "summary":         summary,
        "confidence":      summary_data["chain_confidence"],
        "confidence_breakdown": {
            "chain": summary_data["chain_confidence"],
            "relationship": summary_data["relationship_confidence"],
            "stage_max": max((s["confidence"] for s in stages), default=0.0),
            "evidence_coverage_pct": summary_data["evidence_coverage_pct"],
            "basis": summary_data["confidence_basis"],
        },
        "relationships":   relationships,
        "evidence_coverage": {
            "distinct_events": summary_data["distinct_events"],
            "distinct_sources": summary_data["distinct_sources"],
            "coverage_pct": summary_data["evidence_coverage_pct"],
            "alert_count": len(alerts),
        },
        "observed_stages": observed_count,
        "total_stages":    total_stages,
        "coverage_pct":    round((observed_count / total_stages) * 100, 1),
        "hierarchy":       _build_hierarchy(stages, alerts),
    }


def _build_chain_for_incident(
    alerts: List[Dict],
    incident: Dict,
    by_id: Optional[Dict[Any, Dict]] = None,
    order: Optional[Dict[Any, int]] = None,
    by_ip: Optional[Dict[str, List[Dict]]] = None,
) -> Optional[Dict]:
    """Build an attack chain scoped to a specific incident's alerts.

    The optional indexes are supplied by reconstruct_attack_chains() to avoid
    an O(alerts x incidents) rescan; callers using the 2-argument form keep the
    original behaviour.
    """
    # CLUESTREAM fix (AUD-DET-02): correlate_incidents() emits an "alerts" list of
    # summary dicts, never "alert_ids". Reading the wrong key made this function fall
    # back to all alerts and attribute unrelated stages as "Observed" in the chain.
    summaries = incident.get("alerts") or []
    incident_alert_ids = {
        (a.get("alert_id") if isinstance(a, dict) else a) for a in summaries
    } | set(incident.get("alert_ids", []))
    incident_alert_ids.discard(None)
    if incident_alert_ids:
        if by_id is not None and order is not None:
            # O(k) lookup instead of O(alerts); restore original alert order so
            # chain IDs and evidence ordering are unchanged.
            incident_alerts = sorted(
                (by_id[aid] for aid in incident_alert_ids if aid in by_id),
                key=lambda a: order.get(a.get("alert_id"), 0),
            )
        else:
            incident_alerts = [a for a in alerts if a.get("alert_id") in incident_alert_ids]
    else:
        # Fallback by source IP only. Never fall back to ALL alerts: that would
        # contaminate this incident with unrelated detections.
        incident_ips = {str(ip) for ip in (incident.get("source_ips") or [])}
        if by_ip is not None:
            incident_alerts = [a for ip in incident_ips for a in by_ip.get(ip, [])]
            # Preserve original alert order when a single alert matches several IPs.
            if order is not None:
                incident_alerts.sort(key=lambda a: order.get(a.get("alert_id"), 0))
        else:
            incident_alerts = [a for a in alerts if str(a.get("source_ip")) in incident_ips] if incident_ips else []

    if not incident_alerts:
        return None

    stage_to_alerts: Dict[str, List[Dict]] = {s: [] for s in ATTACK_CHAIN_STAGES}

    for alert in incident_alerts:
        stage = _resolve_stage(alert)
        if stage and stage in stage_to_alerts:
            stage_to_alerts[stage].append(alert)

    stages = []
    for stage_name in ATTACK_CHAIN_STAGES:
        stages.append(_build_stage(stage_name, stage_to_alerts[stage_name]))

    stages = _infer_suspected_stages(stages, incident_alerts)

    observed_count = sum(1 for s in stages if s["status"] == "Observed")
    total_stages = len(ATTACK_CHAIN_STAGES)

    if observed_count == 0:
        return None

    relationships = _build_relationships(incident_alerts)
    summary_data = _evidence_summary(incident_alerts, relationships)
    observed_names = [s["stage_name"] for s in stages if s["status"] == "Observed"]
    suspected_names = [s["stage_name"] for s in stages if s["status"] == "Suspected"]
    chain_type = "multi_stage_attack" if observed_count >= 2 else "single_stage_observation"
    summary = (
        f"{'Reconstructed multi-stage attack' if observed_count >= 2 else 'Isolated single-stage activity'}"
        f" spanning {observed_count}/{total_stages} stages observed: " + " → ".join(observed_names)
    )
    if suspected_names:
        shown = suspected_names[:3]
        suffix = f" (+{len(suspected_names)-3} more)" if len(suspected_names) > 3 else ""
        summary += f" | Suspected (indirect evidence only): {', '.join(shown)}{suffix}"

    chain_id = _chain_id(
        "incident",
        incident.get("incident_id", ""),
        sorted(str(a.get("alert_id", "")) for a in incident_alerts),
    )

    # Collect entities from the chain's alerts
    chain_ips   = sorted(set(a.get("source_ip") for a in incident_alerts if a.get("source_ip")))
    chain_users = sorted(set(
        a.get("username") or a.get("successful_username")
        for a in incident_alerts
        if a.get("username") or a.get("successful_username")
    ))
    chain_hosts = sorted(set(a.get("hostname") for a in incident_alerts if a.get("hostname")))

    return {
        "chain_id":        chain_id,
        "incident_id":     incident.get("incident_id"),
        "chain_type":      chain_type,
        "source_ips":      chain_ips,
        "usernames":       chain_users,
        "hosts":           chain_hosts,
        "stages":          stages,
        "summary":         summary,
        "confidence":      summary_data["chain_confidence"],
        "confidence_breakdown": {
            "chain": summary_data["chain_confidence"],
            "relationship": summary_data["relationship_confidence"],
            "stage_max": max((s["confidence"] for s in stages), default=0.0),
            "evidence_coverage_pct": summary_data["evidence_coverage_pct"],
            "basis": summary_data["confidence_basis"],
        },
        "relationships":   relationships,
        "evidence_coverage": {
            "distinct_events": summary_data["distinct_events"],
            "distinct_sources": summary_data["distinct_sources"],
            "coverage_pct": summary_data["evidence_coverage_pct"],
            "alert_count": len(incident_alerts),
        },
        "observed_stages": observed_count,
        "total_stages":    total_stages,
        "coverage_pct":    round((observed_count / total_stages) * 100, 1),
        "hierarchy":       _build_hierarchy(stages, incident_alerts),
    }   
