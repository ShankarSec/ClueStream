"""
CLUESTREAM — Cognitive Investigation Engine
Reconstructs correlated incidents into chronological, evidence-backed narratives
that a human SOC analyst can understand, validate, and communicate.

Epistemic discipline:
  - OBSERVED   : Directly present in the raw log / parsed event fields.
  - INFERRED   : Derived from multiple observed events or rule/MITRE mappings.
  - HYPOTHESIS : Possible explanation requiring further analyst validation.
  - UNKNOWN    : Information that the available data cannot establish.

Never fabricates missing steps to create a complete story.
Every narrative statement carries traceable evidence references.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

EPISTEMIC_LEGEND: Dict[str, str] = {
    "OBSERVED": "Directly present in the ingested log records.",
    "INFERRED": "Derived by correlating multiple observed events or mapping alert types to MITRE ATT&CK.",
    "HYPOTHESIS": "A plausible explanation or assessment requiring further analyst validation.",
    "UNKNOWN": "Information that the available telemetry cannot establish.",
}

_STAGE_TO_NARRATIVE_PHASE: Dict[str, str] = {
    "Reconnaissance": "Initial reconnaissance",
    "Initial Access": "Initial activity",
    "Credential Access": "Account compromise indicators",
    "Execution": "Execution activity",
    "Persistence": "Persistence indicators",
    "Privilege Escalation": "Privilege escalation",
    "Defense Evasion": "Defense evasion indicators",
    "Discovery": "Internal reconnaissance",
    "Lateral Movement": "Lateral movement",
    "Collection": "Data collection",
    "Command and Control": "Command and control",
    "Exfiltration": "Potential data exfiltration",
    "Impact": "Potential impact",
}

_AUTH_FAIL_TYPES = frozenset({
    "AUTH_BRUTE_FORCE", "MULTI_ACCOUNT_FAILURES", "HTTP_BRUTE_FORCE",
    "VPN_BRUTE_FORCE", "CLOUD_BRUTE_FORCE", "AUTH_FAILURE", "FAILED_LOGON",
})
_AUTH_SUCCESS_TYPES = frozenset({
    "AUTH_FAILURES_THEN_SUCCESS", "AUTH_SUCCESS", "SUCCESSFUL_LOGON", "IMPOSSIBLE_TRAVEL",
})
_RECON_TYPES = frozenset({
    "PORT_SCAN", "WEB_RECONNAISSANCE", "ADMIN_PATH_PROBING", "WHOAMI_EXECUTION",
})
_PRIVESC_TYPES = frozenset({
    "AD_PRIVILEGE_ESCALATION", "S4U_ABUSE", "CLOUD_ADMIN_RISK", "ACCOUNT_CREATED",
})
_LATERAL_TYPES = frozenset({
    "LATERAL_MOVEMENT", "PASS_THE_HASH", "KERBEROASTING", "ASREP_ROASTING", "IMPOSSIBLE_TRAVEL",
})
_EXEC_TYPES = frozenset({
    "POWERSHELL_EXECUTION", "SYSMON_SUSPICIOUS_PROCESS", "WEBSHELL",
    "WEBSHELL_ACTIVITY", "COMMAND_INJECTION", "SUSPICIOUS_COMMAND",
})
_EXFIL_TYPES = frozenset({
    "LARGE_DATA_EXFIL", "DNS_TUNNELING", "DB_BULK_EXTRACTION", "USB_INSERTION", "S3_EXPOSURE",
})


def _parse_ts(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        s = str(value).strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _clean(value: Any) -> str:
    s = str(value or "").strip()
    return "" if s.lower() in ("none", "unknown", "null", "n/a", "-") else s


def _extract_evidence_refs(alert: Dict[str, Any], limit: int = 10) -> List[Dict[str, Any]]:
    refs: List[Dict[str, Any]] = []
    for ev in (alert.get("evidence") or [])[:limit]:
        if not isinstance(ev, dict):
            continue
        refs.append({
            "alert_id": str(alert.get("alert_id") or ""),
            "event_id": str(ev.get("event_id") or ""),
            "source_file": str(ev.get("source_file") or ""),
            "line_number": ev.get("line_number") or ev.get("source_record_number"),
            "timestamp": ev.get("timestamp") or alert.get("timestamp") or alert.get("first_seen"),
            "raw_line": str(ev.get("raw_line") or ev.get("raw") or "")[:1000],
        })
    return refs


def _step_confidence(alert: Dict[str, Any], refs: List[Dict[str, Any]]) -> Dict[str, Any]:
    raw_conf = float(alert.get("confidence") or 0)
    ev_count = int(alert.get("evidence_count") or len(refs) or 0)
    has_ts = bool(_parse_ts(alert.get("first_seen") or alert.get("timestamp")))
    if raw_conf >= 75 and ev_count >= 2 and has_ts:
        level = "HIGH"
        reason = f"Detector confidence {raw_conf:.0f}% backed by {ev_count} evidence record(s) and valid timestamp."
    elif raw_conf >= 45 and ev_count >= 1:
        level = "MEDIUM"
        reason = f"Detector confidence {raw_conf:.0f}% with {ev_count} evidence record(s)" + ("" if has_ts else " (missing timestamp).")
    else:
        level = "LOW"
        reason = f"Limited corroboration (confidence {raw_conf:.0f}%, {ev_count} evidence record(s))."
    return {"level": level, "score": round(raw_conf, 1), "reason": reason}


def _describe_alert_step(alert: Dict[str, Any]) -> Tuple[str, str, str]:
    """Return (phase_label, epistemic_status, human_readable_statement)."""
    atype = str(alert.get("alert_type") or "UNKNOWN_ACTIVITY")
    name = str(alert.get("name") or atype.replace("_", " ").title())
    src_ip = _clean(alert.get("source_ip"))
    dst_ip = _clean(alert.get("dest_ip"))
    user = _clean(alert.get("username") or alert.get("successful_username"))
    host = _clean(alert.get("hostname"))
    # A deduplicated alert keeps occurrence_count=1 (one merged finding) while its
    # evidence list still holds every original source observation. Report the
    # number of underlying records so the narrative does not understate what was
    # actually observed. All three values are real fields on the alert.
    occ = max(
        int(alert.get("occurrence_count") or 1),
        int(alert.get("evidence_count") or 0),
        len(alert.get("evidence") or []),
    )
    mitre = alert.get("mitre_attack") or {}
    tactic = _clean(mitre.get("tactic"))

    phase = _STAGE_TO_NARRATIVE_PHASE.get(tactic, "Observed security activity")
    if atype in _AUTH_FAIL_TYPES:
        phase = "Initial activity" if occ < 5 else "Account compromise indicators"
    elif atype == "AUTH_FAILURES_THEN_SUCCESS":
        phase = "Account compromise indicators"
    elif atype in _RECON_TYPES:
        phase = "Internal reconnaissance"
    elif atype in _LATERAL_TYPES:
        phase = "Lateral movement"
    elif atype in _PRIVESC_TYPES:
        phase = "Privilege escalation"
    elif atype in _EXEC_TYPES:
        phase = "Execution activity"
    elif atype in _EXFIL_TYPES:
        phase = "Potential impact"

    where_parts = []
    if src_ip:
        where_parts.append(f"from source IP {src_ip}")
    if dst_ip:
        where_parts.append(f"to destination {dst_ip}")
    if host:
        where_parts.append(f"on host {host}")
    where = " ".join(where_parts) if where_parts else "in the analysed logs"
    who = f" involving account '{user}'" if user else ""

    if atype == "AUTH_FAILURES_THEN_SUCCESS":
        stmt = (
            f"Multiple authentication failures were followed by a successful login{who} {where} "
            f"({occ} related event(s) recorded under {name})."
        )
        epistemic = "INFERRED"
    elif atype in _AUTH_FAIL_TYPES:
        stmt = f"Repeated authentication failures were recorded{who} {where} ({occ} event(s); {name})."
        epistemic = "OBSERVED"
    elif atype in _PRIVESC_TYPES:
        stmt = f"Privilege-related or account-elevation activity ({name}) was recorded{who} {where}."
        epistemic = "OBSERVED"
    elif atype in _EXEC_TYPES:
        proc = _clean(alert.get("process") or (alert.get("extra") or {}).get("process"))
        proc_txt = f" executing '{proc}'" if proc else ""
        stmt = f"Suspicious execution ({name}){proc_txt} was recorded{who} {where}."
        epistemic = "OBSERVED"
    elif atype in _LATERAL_TYPES:
        stmt = f"Activity indicative of lateral movement or credential abuse ({name}) was observed{who} {where}."
        epistemic = "INFERRED"
    elif atype in _EXFIL_TYPES:
        stmt = f"Unusual data transfer or exfiltration indicator ({name}) was observed{who} {where}."
        epistemic = "INFERRED"
    else:
        desc = _clean(alert.get("description"))
        stmt = f"{name} was detected{who} {where}." + (f" {desc}" if desc and desc != name else "")
        epistemic = "OBSERVED" if alert.get("evidence") else "INFERRED"

    return phase, epistemic, stmt


def _build_entities_for_alerts(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    entities: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def _touch(etype: str, name: str, role: str, ts: Optional[str], stage: str, sev: str) -> None:
        if not name:
            return
        key = (etype, name)
        if key not in entities:
            entities[key] = {
                "name": name,
                "entity_type": etype,
                "roles": set(),
                "first_seen": ts,
                "last_seen": ts,
                "event_count": 0,
                "stages": set(),
                "max_severity": sev or "LOW",
            }
        rec = entities[key]
        rec["roles"].add(role)
        rec["event_count"] += 1
        if stage:
            rec["stages"].add(stage)
        if ts:
            if not rec["first_seen"] or ts < rec["first_seen"]:
                rec["first_seen"] = ts
            if not rec["last_seen"] or ts > rec["last_seen"]:
                rec["last_seen"] = ts
        sev_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
        if sev_order.get(str(sev).upper(), 0) > sev_order.get(str(rec["max_severity"]).upper(), 0):
            rec["max_severity"] = str(sev).upper()

    for a in alerts:
        ts = _clean(a.get("first_seen") or a.get("timestamp")) or None
        stage = _clean((a.get("mitre_attack") or {}).get("tactic"))
        sev = str(a.get("severity") or "LOW").upper()
        _touch("host", _clean(a.get("hostname")), "Affected Host", ts, stage, sev)
        _touch("user", _clean(a.get("username") or a.get("successful_username")), "Involved Account", ts, stage, sev)
        _touch("ip", _clean(a.get("source_ip")), "Source IP", ts, stage, sev)
        _touch("ip", _clean(a.get("dest_ip")), "Destination IP", ts, stage, sev)
        proc = _clean(a.get("process") or (a.get("extra") or {}).get("process"))
        _touch("process", proc, "Executed Process", ts, stage, sev)

    out = []
    for rec in sorted(entities.values(), key=lambda x: (-x["event_count"], x["entity_type"], x["name"])):
        out.append({
            "name": rec["name"],
            "entity_type": rec["entity_type"],
            "role": ", ".join(sorted(rec["roles"])),
            "first_seen": rec["first_seen"],
            "last_seen": rec["last_seen"],
            "event_count": rec["event_count"],
            "stages": sorted(rec["stages"]),
            "risk_relevance": rec["max_severity"],
            "investigation_status": "Requires Validation" if rec["max_severity"] in ("CRITICAL", "HIGH") else "Observed",
        })
    return out


def _detect_transitions(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    transitions: List[Dict[str, Any]] = []
    for prev, curr in zip(steps, steps[1:]):
        p_ent = prev.get("entities") or {}
        c_ent = curr.get("entities") or {}
        shared: List[str] = []
        for field in ("users", "hosts", "source_ips"):
            overlap = sorted(set(p_ent.get(field) or []) & set(c_ent.get(field) or []))
            if overlap:
                shared.append(f"{field[:-1]}={overlap[0]}")
        if not shared:
            continue
        p_type = prev.get("alert_type", "")
        c_type = curr.get("alert_type", "")
        if p_type in _AUTH_FAIL_TYPES and c_type in _AUTH_SUCCESS_TYPES:
            ttype = "Authentication Failure → Success"
            rationale = f"Authentication failures were followed by a successful authentication sharing {', '.join(shared)}."
        elif prev.get("phase") != curr.get("phase"):
            ttype = f"{prev.get('phase')} → {curr.get('phase')}"
            rationale = f"Subsequent activity progressed to '{curr.get('phase')}' sharing {', '.join(shared)}."
        else:
            ttype = "Sequential Correlated Activity"
            rationale = f"Chronologically ordered events share {', '.join(shared)}."
        transitions.append({
            "from_step": prev["step_number"],
            "to_step": curr["step_number"],
            "transition_type": ttype,
            "epistemic_status": "INFERRED",
            "rationale": rationale,
            "shared_entities": shared,
            "evidence_refs": (prev.get("evidence_refs") or [])[:2] + (curr.get("evidence_refs") or [])[:2],
        })
    return transitions


def _build_gaps_and_next_steps(
    alerts: List[Dict[str, Any]],
    ingestion_detail: Optional[Dict[str, Any]],
    evidence_manifest: Optional[Dict[str, Any]],
) -> Tuple[List[str], List[str], List[str]]:
    assumptions = [
        "MITRE ATT&CK mappings are inferred from alert types and do not prove adversary intent.",
        "Correlated events sharing an IP address may reflect NAT, VPN, or shared infrastructure unless corroborated by user/host identity.",
    ]
    gaps: List[str] = []
    next_steps: List[str] = []

    missing_ts = sum(1 for a in alerts if not _parse_ts(a.get("first_seen") or a.get("timestamp")))
    if missing_ts:
        gaps.append(f"{missing_ts} alert(s) lack a valid normalized timestamp; exact chronological ordering is uncertain.")

    sources = {
        str(ev.get("source_file") or "")
        for a in alerts for ev in (a.get("evidence") or []) if isinstance(ev, dict) and ev.get("source_file")
    }
    if len(sources) <= 1:
        gaps.append("Findings originate from a single log source; cross-source corroboration (e.g., EDR + Auth + Network) is unavailable.")

    if evidence_manifest and not evidence_manifest.get("verified", False):
        gaps.append("Source file SHA-256 hashes were recorded at ingestion, not re-verified against original storage.")

    per_file = (ingestion_detail or {}).get("per_file") or []
    malformed = sum(int(f.get("malformed", 0) or 0) for f in per_file)
    if malformed:
        gaps.append(f"{malformed} malformed log line(s) could not be parsed and may conceal additional context.")

    atypes = {str(a.get("alert_type") or "") for a in alerts}
    if atypes & (_AUTH_FAIL_TYPES | _AUTH_SUCCESS_TYPES):
        next_steps.append("Verify with the account owner or identity provider whether the observed authentication activity was authorized.")
        next_steps.append("Check source IP reputation, geolocation, and VPN/MFA logs around the login timestamp.")
    if atypes & _PRIVESC_TYPES:
        next_steps.append("Audit recent privileged group memberships, role assignments, and change-management tickets.")
    if atypes & _EXEC_TYPES:
        next_steps.append("Inspect full process trees, parent-child lineage, and command-line arguments on affected hosts.")
    if atypes & _LATERAL_TYPES:
        next_steps.append("Review SMB/WinRM/RDP/Kerberos logs across peer hosts to bound potential lateral movement.")
    if atypes & _EXFIL_TYPES:
        next_steps.append("Inspect proxy, DNS, and firewall egress volumes to confirm whether sensitive data left the environment.")
    if not next_steps:
        next_steps.append("Collect additional endpoint, authentication, and network telemetry to corroborate or rule out malicious activity.")

    return assumptions, gaps, next_steps


def _build_single_story(
    incident: Dict[str, Any],
    alerts: List[Dict[str, Any]],
    *,
    ingestion_detail: Optional[Dict[str, Any]] = None,
    evidence_manifest: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    inc_id = str(incident.get("incident_id") or "INC-UNASSIGNED")
    title = str(incident.get("title") or "Security Investigation")

    # Sort alerts chronologically (missing timestamps placed last, deterministically by alert_id)
    def _sort_key(a: Dict[str, Any]) -> Tuple[int, str, str]:
        dt = _parse_ts(a.get("first_seen") or a.get("timestamp"))
        return (0 if dt else 1, dt.isoformat() if dt else "", str(a.get("alert_id") or ""))

    ordered = sorted(alerts, key=_sort_key)
    steps: List[Dict[str, Any]] = []
    for idx, a in enumerate(ordered, start=1):
        refs = _extract_evidence_refs(a)
        phase, epistemic, stmt = _describe_alert_step(a)
        conf = _step_confidence(a, refs)
        mitre = a.get("mitre_attack") or {}
        steps.append({
            "step_number": idx,
            "alert_id": str(a.get("alert_id") or ""),
            "alert_type": str(a.get("alert_type") or ""),
            "severity": str(a.get("severity") or "LOW").upper(),
            "phase": phase,
            "epistemic_status": epistemic,
            "statement": stmt,
            "timestamp": _clean(a.get("first_seen") or a.get("timestamp")) or None,
            "last_seen": _clean(a.get("last_seen")) or None,
            "entities": {
                "hosts": [x for x in [_clean(a.get("hostname"))] if x],
                "users": [x for x in [_clean(a.get("username") or a.get("successful_username"))] if x],
                "source_ips": [x for x in [_clean(a.get("source_ip"))] if x],
                "dest_ips": [x for x in [_clean(a.get("dest_ip"))] if x],
                "processes": [x for x in [_clean(a.get("process") or (a.get("extra") or {}).get("process"))] if x],
            },
            "mitre": {
                "id": _clean(mitre.get("id")),
                "name": _clean(mitre.get("name")),
                "tactic": _clean(mitre.get("tactic")),
                "provenance": "INFERRED",
            } if mitre.get("id") or mitre.get("tactic") else None,
            "confidence": conf,
            "evidence_refs": refs,
        })

    transitions = _detect_transitions(steps)
    entities = _build_entities_for_alerts(ordered)
    assumptions, gaps, next_steps = _build_gaps_and_next_steps(ordered, ingestion_detail, evidence_manifest)

    hosts = [e["name"] for e in entities if e["entity_type"] == "host"]
    users = [e["name"] for e in entities if e["entity_type"] == "user"]
    ips = [e["name"] for e in entities if e["entity_type"] == "ip"]
    # Use the full observation window on each alert, not just its start. A
    # deduplicated brute-force alert may start at 10:42 but end at 10:46; the
    # executive summary must not claim "between 10:42 and 10:42".
    first_seen = next((s["timestamp"] for s in steps if s["timestamp"]), None)
    window_ends = [s["last_seen"] for s in steps if s["last_seen"]]
    last_seen = max(window_ends) if window_ends else next(
        (s["timestamp"] for s in reversed(steps) if s["timestamp"]), None)

    avg_conf = round(sum(s["confidence"]["score"] for s in steps) / len(steps), 1) if steps else 0.0
    conf_level = "HIGH" if avg_conf >= 75 and len(steps) >= 2 else ("MEDIUM" if avg_conf >= 45 else "LOW")

    exec_parts = [
        f"Between {first_seen or 'an unknown start time'} and {last_seen or 'an unknown end time'}, "
        f"{len(steps)} correlated security finding(s) were observed"
        + (f" across host(s) {', '.join(hosts[:3])}" if hosts else "")
        + (f" involving account(s) {', '.join(users[:3])}" if users else "")
        + (f" from IP(s) {', '.join(ips[:3])}" if ips else "")
        + "."
    ]
    if transitions:
        exec_parts.append(f"Key progression includes: {transitions[0]['transition_type']}.")
    if gaps:
        exec_parts.append(f"Investigation uncertainty remains ({len(gaps)} gap(s) identified).")

    final_assessment = {
        "status": "Requires Analyst Validation",
        "epistemic_status": "HYPOTHESIS",
        "confidence_level": conf_level,
        "confidence_score": avg_conf,
        "confidence_reason": (
            f"Average step confidence {avg_conf:.0f}% across {len(steps)} step(s) and "
            f"{len(transitions)} entity-linked transition(s)."
        ),
        "summary": (
            "The investigation identifies a potentially connected sequence of suspicious activity. "
            "Additional evidence is required to confirm whether the activity was malicious and whether "
            "any account or host was compromised."
        ),
    }

    story_id = "STORY-" + hashlib.sha256(f"{inc_id}|{len(steps)}".encode()).hexdigest()[:12].upper()
    return {
        "story_id": story_id,
        "incident_id": inc_id,
        "title": title,
        "priority": incident.get("priority", "P4"),
        "severity": incident.get("severity", "LOW"),
        "first_seen": first_seen,
        "last_seen": last_seen,
        "executive_explanation": " ".join(exec_parts),
        "narrative_steps": steps,
        "transitions": transitions,
        "entities": entities,
        "unconfirmed_assumptions": assumptions,
        "investigation_gaps": gaps,
        "recommended_next_steps": next_steps,
        "final_assessment": final_assessment,
        "evidence_count": sum(len(s["evidence_refs"]) for s in steps),
    }


def build_cognitive_investigation(
    alerts: Iterable[Dict[str, Any]],
    incidents: Optional[List[Dict[str, Any]]] = None,
    *,
    ingestion_detail: Optional[Dict[str, Any]] = None,
    evidence_manifest: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build unified, evidence-traced cognitive incident stories for all incidents."""
    alert_list = list(alerts or [])
    by_id = {str(a.get("alert_id") or ""): a for a in alert_list if a.get("alert_id")}
    stories: List[Dict[str, Any]] = []
    covered_ids: Set[str] = set()

    for inc in incidents or []:
        # correlation.py emits `alerts` as a list of compact summary dicts, not
        # a list of IDs. Stringifying those dicts produced keys such as
        # "{'alert_id': 'A-1'}" that never matched `by_id`, so every correlated
        # incident silently fell back to a single INC-UNCORRELATED story. Read
        # the alert_id field from dicts, exactly as attack_chain.py does.
        raw_members = inc.get("alerts") or inc.get("alert_ids") or []
        inc_alert_ids = []
        for member in raw_members:
            aid = member.get("alert_id") if isinstance(member, dict) else member
            if aid is not None and str(aid):
                inc_alert_ids.append(str(aid))
        members = [by_id[aid] for aid in dict.fromkeys(inc_alert_ids) if aid in by_id]
        if not members:
            # Fallback match by incident_id
            inc_id = inc.get("incident_id")
            members = [a for a in alert_list if a.get("incident_id") == inc_id]
        if not members:
            continue
        covered_ids.update(str(m.get("alert_id") or "") for m in members)
        stories.append(_build_single_story(
            inc, members,
            ingestion_detail=ingestion_detail,
            evidence_manifest=evidence_manifest,
        ))

    leftover = [a for a in alert_list if str(a.get("alert_id") or "") not in covered_ids]
    if leftover:
        stories.append(_build_single_story(
            {"incident_id": "INC-UNCORRELATED", "title": "Uncorrelated Security Findings",
             "priority": "P4", "severity": leftover[0].get("severity", "LOW")},
            leftover,
            ingestion_detail=ingestion_detail,
            evidence_manifest=evidence_manifest,
        ))

    total_steps = sum(len(s["narrative_steps"]) for s in stories)
    total_gaps = sum(len(s["investigation_gaps"]) for s in stories)
    overview = (
        f"Reconstructed {len(stories)} incident story/stories covering {total_steps} chronological step(s). "
        f"{total_gaps} investigation gap(s) documented."
        if stories else "No suspicious alerts were detected in the analysed telemetry; no incident story was constructed."
    )

    ledger: List[Dict[str, Any]] = []
    for story in stories:
        for step in story.get("narrative_steps", []):
            if str(step.get("epistemic_status", "")).upper() in ("HYPOTHESIS", "UNKNOWN"):
                ledger.append({
                    "story_id": story.get("story_id"),
                    "incident_id": story.get("incident_id"),
                    "type": "STEP",
                    "status": str(step.get("epistemic_status", "")).upper(),
                    "statement": step.get("statement", ""),
                    "evidence_refs": step.get("evidence_refs", []),
                    "falsification_test": "Collect corroborating or contradicting evidence for this step.",
                })
        for gap in story.get("investigation_gaps", []):
            ledger.append({
                "story_id": story.get("story_id"),
                "incident_id": story.get("incident_id"),
                "type": "GAP",
                "status": "OPEN",
                "statement": gap.get("statement", "") if isinstance(gap, dict) else str(gap),
                "evidence_refs": gap.get("evidence_refs", []) if isinstance(gap, dict) else [],
                "falsification_test": "Obtain the missing evidence identified in the gap.",
            })

    return {
        "stories": stories,
        "story_count": len(stories),
        "overview_summary": overview,
        "epistemic_legend": dict(EPISTEMIC_LEGEND),
        "hypothesis_ledger": ledger,
    }
