"""
CLUESTREAM Phase 7 — evidence-first Attack Story & Root Cause Analysis.

Transforms existing phase outputs (alerts, incidents, attack chains, investigation
context/relationships, risk intelligence and asset intelligence) into structured,
explainable investigation narratives.

Governing rule: an observation is never promoted to a confirmed attack, a missing
event is never invented, and a hypothesis is always distinguishable from evidence.

This module is pure, offline, deterministic and additive.  It does not modify any
phase 4/5/6 structure and does not duplicate large event payloads — only evidence
references are retained.
"""
from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

MAX_STORIES = 200
MAX_TIMELINE = 2000
MAX_SEQUENCES = 1000
MAX_HYPOTHESES = 20

# Analytical stage vocabulary aligned with ATT&CK tactics — NOT a mandatory order.
STAGE_TACTICS = {
    "Initial Access": "Initial Access",
    "Execution": "Execution",
    "Persistence": "Persistence",
    "Privilege Escalation": "Privilege Escalation",
    "Defense Evasion": "Defense Evasion",
    "Credential Access": "Credential Access",
    "Discovery": "Discovery",
    "Lateral Movement": "Lateral Movement",
    "Collection": "Collection",
    "Command and Control": "Command and Control",
    "Exfiltration": "Exfiltration",
    "Impact": "Impact",
}
CONFIDENCE_LEVELS = ("VERY LOW", "LOW", "MODERATE", "HIGH", "VERY HIGH")
AUTH_SUCCESS_TYPES = {"AUTH_SUCCESS", "SUCCESSFUL_LOGON", "LOGON_SUCCESS"}
AUTH_FAILURE_TYPES = {"AUTH_FAILURE", "FAILED_LOGON", "AUTH_FAILURES_THEN_SUCCESS",
                     "AUTH_BRUTE_FORCE", "BRUTE_FORCE"}


# ── 7B — temporal reconstruction ────────────────────────────────────────────
def parse_timestamp(value: Any) -> Tuple[Optional[str], Optional[str], str]:
    """Return (normalised_iso_or_None, uncertainty, original_value).

    Never fabricates a timestamp: invalid and missing values stay None and are
    described by an uncertainty marker.  The original value is always preserved.
    """
    if value in (None, "", "None", "Unknown"):
        return None, "missing_timestamp", ""
    raw = str(value)
    text = raw.strip()
    try:
        candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
        dt = datetime.fromisoformat(candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
            return dt.isoformat(), "assumed_utc_no_timezone", raw
        return dt.astimezone(timezone.utc).isoformat(), None, raw
    except ValueError:
        return None, "invalid_timestamp", raw


def _ref(alert: Dict[str, Any]) -> Dict[str, Any]:
    evidence = alert.get("evidence") or []
    first = evidence[0] if evidence and isinstance(evidence[0], dict) else {}
    return {
        "alert_id": alert.get("alert_id"),
        "event_id": first.get("event_id") or alert.get("event_id"),
        "source_file": first.get("source_file") or alert.get("source_file"),
        "line_number": first.get("line_number") or alert.get("line_number"),
    }


def reconstruct_timeline(alerts: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Deterministic timeline from event timestamps; event time != processing time."""
    entries, issues = [], []
    seen_signatures = set()
    for alert in alerts:
        raw_ts = alert.get("timestamp") or alert.get("first_seen")
        norm, uncertainty, original = parse_timestamp(raw_ts)
        signature = str(alert.get("evidence_signature") or alert.get("evidence_canonical_key")
                        or (alert.get("alert_id") or ""))
        duplicate = signature in seen_signatures
        seen_signatures.add(signature)
        if uncertainty:
            issues.append({"alert_id": alert.get("alert_id"), "issue": uncertainty,
                           "original_value": original})
        entries.append({
            "alert_id": alert.get("alert_id"),
            "event_time": norm,
            "raw_timestamp": original,
            "processing_time": alert.get("processed_at"),  # distinct from event time
            "uncertainty": uncertainty,
            "duplicate_source_event": duplicate,
            "alert_type": alert.get("alert_type"),
            "severity": alert.get("severity"),
            "source_ip": alert.get("source_ip"),
            "username": alert.get("username") or (alert.get("norm") or {}).get("username"),
            "hostname": (alert.get("norm") or {}).get("hostname") or alert.get("hostname"),
            "evidence": [_ref(alert)],
            "order_key": norm or ("\uffff" + str(alert.get("alert_id") or "")),
        })
    entries.sort(key=lambda e: (e["order_key"], str(e["alert_id"] or "")))
    for e in entries:
        e.pop("order_key", None)
    return {"entries": entries[:MAX_TIMELINE], "count": len(entries[:MAX_TIMELINE]),
            "timestamp_issues": issues,
            "methodology": "sorted by normalized event time then alert id; missing/invalid times sorted last without invention",
            "causation_warning": "chronological proximity is not proof of causation"}


# ── 7C — attack progression ─────────────────────────────────────────────────
def classify_stage(alert: Dict[str, Any]) -> Optional[str]:
    tactic = (alert.get("mitre_attack") or {}).get("tactic")
    if not tactic:
        return None
    return STAGE_TACTICS.get(str(tactic))


def build_stages(alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_stage: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    unmapped = []
    for alert in alerts:
        stage = classify_stage(alert)
        if stage:
            by_stage[stage].append(alert)
        else:
            unmapped.append({"alert_id": alert.get("alert_id"),
                             "alert_type": alert.get("alert_type"),
                             "reason": "no ATT&CK tactic available for mapping"})
    stages = []
    for stage in sorted(by_stage):
        members = by_stage[stage]
        mitre = sorted({str((a.get("mitre_attack") or {}).get("id") or "")
                        for a in members if (a.get("mitre_attack") or {}).get("id")})
        stages.append({
            "stage": stage,
            "status": "evidence-supported classification",
            "alert_refs": [a.get("alert_id") for a in members],
            "evidence": [_ref(a) for a in members],
            "detection_refs": sorted({str(a.get("alert_type") or "") for a in members}),
            "mitre_technique_refs": mitre,
            "rationale": f"ATT&CK tactic '{stage}' attached to {len(members)} observed alert(s)",
            "confidence_limitation": "analytical classification, not proof of attacker intent or success",
            "contradictory_evidence": [],
        })
    return {"stages": stages, "count": len(stages), "unmapped_activity": unmapped,
            "note": "stages are analytical classifications, not mandatory lifecycle steps"}


# ── 7D — multi-asset path reconstruction ────────────────────────────────────
def build_asset_paths(alerts: List[Dict[str, Any]],
                      asset_intelligence: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Reconstruct paths only from evidence-supported asset relationships."""
    ai = asset_intelligence or {}
    rels = (ai.get("relationships") or {}).get("relationships") or []
    entities = (ai.get("entities") or {}).get("entities") or []
    known = {e.get("entity_id") for e in entities}
    observed_types = {a.get("alert_type") for a in alerts}

    def classify(rel: Dict[str, Any]) -> str:
        status = rel.get("status")
        if status == "observed" and rel.get("evidence"):
            return "directly observed"
        if status == "inferred":
            return "inferred"
        if rel.get("evidence") and rel.get("source_entity") in known:
            return "evidence-supported"
        return "inferred"

    paths = []
    for rel in rels:
        if len(paths) >= MAX_SEQUENCES:
            break
        paths.append({
            "path_id": "PATH-" + hashlib.sha256(
                str(rel.get("relationship_id") or "").encode()).hexdigest()[:12].upper(),
            "source_entity": rel.get("source_entity"),
            "destination_entity": rel.get("destination_entity"),
            "relationship_type": rel.get("type"),
            "status": classify(rel),
            "evidence": rel.get("evidence") or [],
            "confidence_rationale": rel.get("confidence_rationale", ""),
            "limitations": rel.get("limitations", ""),
        })
    # Explicitly record absence of lateral-movement inference from co-occurrence.
    no_lateral = not any(t in observed_types for t in ("LATERAL_MOVEMENT", "REMOTE_EXECUTION"))
    return {
        "paths": paths,
        "count": len(paths),
        "lateral_movement_claim": "none" if no_lateral else "alert-typed only (not inferred from co-occurrence)",
        "no_compromise_from_failed_auth": ("failed authentication is never treated as successful access"
                                           if any(t in observed_types for t in AUTH_FAILURE_TYPES) else "not applicable"),
        "methodology": "derived only from phase 6 evidence-backed relationships; co-occurrence is not a path",
    }


# ── 7E — causal and sequence analysis ───────────────────────────────────────
def build_sequences(timeline_entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Conservative ordered links requiring an explicit shared entity."""
    sequences = []
    for i, prev in enumerate(timeline_entries):
        for nxt in timeline_entries[i + 1:]:
            if len(sequences) >= MAX_SEQUENCES:
                break
            if not (prev.get("event_time") and nxt.get("event_time")):
                continue
            shared = []
            for key in ("source_ip", "username", "hostname"):
                if prev.get(key) and prev.get(key) == nxt.get(key):
                    shared.append(key)
            if not shared:
                continue
            # failed→successful auth is a reported transition, not a compromise claim
            prev_type = str(prev.get("alert_type") or "")
            nxt_type = str(nxt.get("alert_type") or "")
            transition = (prev_type in AUTH_FAILURE_TYPES and nxt_type in AUTH_SUCCESS_TYPES)
            sequences.append({
                "previous_event": prev.get("alert_id"),
                "subsequent_event": nxt.get("alert_id"),
                "relationship_type": "shared_" + "_and_".join(sorted(shared)),
                "evidence": prev.get("evidence", []) + nxt.get("evidence", []),
                "temporal_basis": {"previous": prev["event_time"], "subsequent": nxt["event_time"]},
                "alternative_explanations": [
                    "shared infrastructure or normal user activity",
                    "independent events within the same investigation window",
                ],
                "auth_transition_observed": transition,
                "confidence_limitation": "temporal order plus a shared attribute is correlation, not causation",
            })
    return {"sequences": sequences, "count": len(sequences),
            "methodology": "links require a shared entity attribute; no automatic single-chain stitching",
            "multiple_stories_supported": True}


# ── 7F — root-cause hypotheses ──────────────────────────────────────────────
def build_root_causes(alerts: List[Dict[str, Any]], stages: Dict[str, Any],
                      contradictions: List[Any]) -> Dict[str, Any]:
    """Report only hypotheses supported by available evidence."""
    types = {str(a.get("alert_type") or "") for a in alerts}
    stage_names = {s["stage"] for s in stages.get("stages", [])}
    hypotheses = []

    def add(name, classification, explanation, supporting, alternative, steps, missing=None):
        if len(hypotheses) >= MAX_HYPOTHESES:
            return
        hypotheses.append({
            "hypothesis_id": "RC-" + hashlib.sha256(name.encode()).hexdigest()[:10].upper(),
            "name": name,
            "classification": classification,
            "explanation": explanation,
            "supporting_evidence": supporting,
            "contradictory_evidence": contradictions or [],
            "missing_evidence": missing or [],
            "alternative_explanations": alternative,
            "confidence_limitation": "hypothesis derived only from observed alert fields; not a confirmed cause",
            "recommended_investigation_steps": steps,
        })

    if any(t in AUTH_FAILURE_TYPES for t in types):
        has_success = any(t in AUTH_SUCCESS_TYPES for t in types)
        add("Suspicious authentication activity",
            "evidence-supported finding" if has_success else "probable root-cause hypothesis",
            "Repeated authentication failures are observed" +
            (" and are followed by a successful authentication event" if has_success else
             "; no successful access is evidenced"),
            [a.get("alert_id") for a in alerts if str(a.get("alert_type") or "") in AUTH_FAILURE_TYPES],
            ["credential mistype, password rotation, or automated health checks",
             "legacy application retry behaviour"],
            ["Review authentication source and user context", "Verify whether any success was authorised"],
            missing=None if has_success else ["successful authentication evidence"])
    if "Credential Access" in stage_names:
        add("Possible exposed or weak credentials",
            "possible contributing factor",
            "Credential-access tactics are mapped from alert ATT&CK metadata",
            [a.get("alert_id") for a in alerts if classify_stage(a) == "Credential Access"],
            ["normal credential use by a legitimate user"],
            ["Check credential hygiene and account policy"],
            missing=["independent credential-exposure evidence"])
    if "Privilege Escalation" in stage_names:
        add("Possible excessive privileges",
            "possible contributing factor",
            "Privilege-escalation tactics are mapped from alert ATT&CK metadata",
            [a.get("alert_id") for a in alerts if classify_stage(a) == "Privilege Escalation"],
            ["administrative activity by an authorised operator"],
            ["Review account privileges and change history"])
    if not hypotheses:
        add("Unknown / insufficient evidence",
            "insufficient evidence" if alerts else "unknown",
            "Available alert fields do not support a specific root-cause hypothesis" if alerts
            else "No alerts available to analyse",
            [], ["insufficient data to distinguish explanations"],
            ["Collect additional source telemetry before drawing conclusions"],
            missing=["root-cause-relevant telemetry"])
    return {"hypotheses": hypotheses, "count": len(hypotheses),
            "entry_point_claim": "never inferred — original entry point is not asserted",
            "methodology": "classification from observed alert fields only"}


# ── 7G — story confidence and explainability ────────────────────────────────
def story_confidence(timeline: Dict[str, Any], stages: Dict[str, Any],
                     paths: Dict[str, Any], root_causes: Dict[str, Any],
                     contradictions: List[Any],
                     base_confidence: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Qualitative, scoped confidence; never an average of unrelated values."""
    quals = []
    if len(timeline.get("entries") or []) >= 2:
        quals.append(2)
    if len(stages.get("stages") or []) >= 1:
        quals.append(2)
    if any(p["status"] == "directly observed" for p in paths.get("paths", [])):
        quals.append(2)
    if not timeline.get("timestamp_issues"):
        quals.append(1)
    if contradictions:
        quals.append(-1)
    score = max(0, 2 + sum(quals))
    level = CONFIDENCE_LEVELS[min(4, score)] if score >= 0 else "VERY LOW"
    # Base confidence from phase 5 is referenced, not averaged in.
    base = (base_confidence or {}).get("classification")
    return {
        "classification": level,
        "scopes": {
            "individual_event": "from alert-level evidence references",
            "entity_resolution": "from phase 6 entity status",
            "relationship": "from phase 6 relationship status",
            "attack_stage_assignment": "from ATT&CK tactic on observed alerts",
            "overall_story": level,
            "root_cause_hypothesis": "per-hypothesis classification in root_causes",
        },
        "phase5_reference": base,
        "factors": {"timeline_entries": len(timeline.get("entries") or []),
                    "observed_stages": len(stages.get("stages") or []),
                    "direct_paths": sum(1 for p in paths.get("paths", [])
                                        if p["status"] == "directly observed"),
                    "timestamp_issues": len(timeline.get("timestamp_issues") or []),
                    "contradictions": len(contradictions)},
        "methodology": "qualitative scoped assessment; unrelated confidence values are not averaged",
        "limitation": "heuristic level, not calibrated probability",
    }


# ── 7A/7H — story assembly ──────────────────────────────────────────────────
def _group_alerts(alerts: List[Dict[str, Any]],
                  incidents: Optional[List[Dict[str, Any]]]) -> List[Tuple[str, List[Dict[str, Any]]]]:
    """Group into independent stories by incident membership, else by source IP."""
    by_id = {a.get("alert_id"): a for a in alerts}
    groups: Dict[str, List[Dict[str, Any]]] = {}
    assigned = set()
    for inc in incidents or []:
        ids = [str(x) for x in (inc.get("alerts") or inc.get("alert_ids") or [])]
        members = [by_id[x] for x in ids if x in by_id]
        if not members:
            ips = set(str(x) for x in (inc.get("source_ips") or []))
            members = [a for a in alerts if str(a.get("source_ip") or "") in ips]
        if members:
            key = "INC-" + hashlib.sha256(
                "|".join(sorted(str(m.get("alert_id")) for m in members)).encode()).hexdigest()[:10].upper()
            groups[key] = members
            assigned.update(id(m) for m in members)
    for alert in alerts:
        if id(alert) in assigned:
            continue
        key = "SRC-" + hashlib.sha256(str(alert.get("source_ip") or "unknown").encode()).hexdigest()[:10].upper()
        groups.setdefault(key, []).append(alert)
    return sorted(groups.items())


def build_attack_story(alerts: Iterable[Dict[str, Any]], *,
                       incidents: Optional[List[Dict[str, Any]]] = None,
                       chains: Optional[List[Dict[str, Any]]] = None,
                       context: Optional[Dict[str, Any]] = None,
                       relationships: Optional[Dict[str, Any]] = None,
                       risk_intelligence: Optional[Dict[str, Any]] = None,
                       asset_intelligence: Optional[Dict[str, Any]] = None,
                       investigation_id: str = "INVESTIGATION") -> Dict[str, Any]:
    """Build zero or more independent, evidence-backed attack stories."""
    rows = list(alerts or [])
    rel = relationships or {}
    contradictions = list(rel.get("contradictions") or [])
    missing = sorted(set((context or {}).get("missing_context") or []))
    base_conf = (risk_intelligence or {}).get("confidence")
    stories = []
    for key, members in _group_alerts(rows, incidents):
        if len(stories) >= MAX_STORIES:
            break
        timeline = reconstruct_timeline(members)
        stages = build_stages(members)
        paths = build_asset_paths(members, asset_intelligence)
        sequences = build_sequences(timeline["entries"])
        root_causes = build_root_causes(members, stages, contradictions)
        confidence = story_confidence(timeline, stages, paths, root_causes,
                                      contradictions, base_conf)
        stage_names = [s["stage"] for s in stages["stages"]]
        evidence_refs = sorted({str((r or {}).get("alert_id") or "")
                                for r in timeline["entries"] for r in r.get("evidence", []) if (r or {}).get("alert_id")})
        assets = sorted({str(e.get("hostname")) for e in timeline["entries"] if e.get("hostname")})
        users = sorted({str(u) for u in (e.get("username") for e in timeline["entries"]) if u})
        services = sorted({str(s.get("service")) for s in
                           ((asset_intelligence or {}).get("services") or {}).get("services", [])
                           if s.get("service")})
        title = ("Attack story " + key + (" · " + " → ".join(stage_names) if stage_names else " · unmapped activity"))
        summary = (
            f"{len(members)} observed alert(s), {len(stages['stages'])} evidence-supported stage(s), "
            f"{len(paths['paths'])} asset relationship(s), {len(sequences['sequences'])} sequence link(s). "
            f"Confidence {confidence['classification']}. No missing event was invented."
        )
        stories.append({
            "story_id": "STORY-" + hashlib.sha256(key.encode()).hexdigest()[:12].upper(),
            "investigation_id": investigation_id,
            "title": title,
            "summary": summary,
            "associated_events": len(members),
            "associated_alerts": evidence_refs,
            "associated_assets": assets,
            "associated_users": users,
            "associated_services": services[:20],
            "timeline": timeline,
            "attack_stages": stages,
            "asset_paths": paths,
            "sequences": sequences,
            "root_causes": root_causes,
            "confidence": confidence,
            "hypotheses": [h["name"] for h in root_causes["hypotheses"]],
            "evidence_references": evidence_refs,
            "contradictions": contradictions,
            "missing_information": missing,
            "chain_reference_count": len(chains or []),
            "limitations": [
                "observations are not confirmed malicious activity",
                "missing attack stages are not fabricated",
                "hypotheses are distinguishable from evidence",
            ],
        })
    return {
        "stories": stories,
        "count": len(stories),
        "investigation_id": investigation_id,
        "epistemic_levels": [
            "observed event", "correlated event", "suspected activity",
            "evidence-supported stage", "reconstructed sequence",
            "root-cause hypothesis", "confirmed finding", "unknown/unresolved",
        ],
        "methodology": "evidence-first reconstruction from existing phase outputs; no fabricated events, stages or causes",
        "limits": {"max_stories": MAX_STORIES, "max_timeline": MAX_TIMELINE,
                   "max_sequences": MAX_SEQUENCES, "max_hypotheses": MAX_HYPOTHESES},
    }
