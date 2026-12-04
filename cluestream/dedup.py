
"""Time-window alert deduplication with deterministic grouping."""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import logging
import secrets

DEFAULT_WINDOW_MINUTES=5

log = logging.getLogger("cluestream.dedup")


class CleanupFailed(RuntimeError):
    """Raised when an identity index cannot be closed cleanly after dedup.

    Previously imported from the (now removed) web worker isolation module.
    The CLI runs dedup in-process, so the exception is owned here.
    """

    def __init__(self, resource: str, error_id: str):
        super().__init__(f"{resource} cleanup failed (error id {error_id})")
        self.resource = resource
        self.error_id = error_id


def _close_identity_store(store, primary: BaseException | None) -> None:
    """Close the enhanced-dedup identity store without masking a primary failure."""
    if store is None:
        return
    try:
        store.close()
    except Exception as exc:
        error_id = secrets.token_hex(4)
        log.error("identity index cleanup failed (error id %s, type %s)",
                  error_id, type(exc).__name__)
        note = f"identity index cleanup failed ({error_id})"
        if primary is not None:
            add_note = getattr(primary, "add_note", None)
            if callable(add_note):
                add_note(note)
            return
        raise CleanupFailed("identity_index", error_id) from exc

def _parse(value):
    if isinstance(value,datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    if isinstance(value,str) and value:
        try:
            d=datetime.fromisoformat(value.replace("Z","+00:00"))
            return d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)
        except ValueError: return None
    return None

def deduplicate_alerts(alerts,window_minutes=DEFAULT_WINDOW_MINUTES):
    """Merge same-type, same-entity alerts within a fixed window anchored at the group's first alert.

    (CLUESTREAM AUD-DET-11: earlier wording claimed a "true sliding window"; the implementation
    anchors each cluster at its first event, which is deliberate and documented here.)"""
    if not alerts: return []
    buckets=defaultdict(list)
    passthrough=[]
    for alert in alerts:
        key=(alert.get("alert_type"),alert.get("source_ip"),alert.get("username"),alert.get("hostname"))
        ts=_parse(alert.get("timestamp"))
        if ts is None:
            passthrough.append(alert.copy())
        else:
            buckets[key].append((ts,alert))
    result=[]
    for key,items in buckets.items():
        items.sort(key=lambda x:x[0])
        clusters=[]
        cluster=[]
        for item in items:
            if cluster and item[0]-cluster[0][0] > timedelta(minutes=max(0,window_minutes)):
                clusters.append(cluster); cluster=[]
            cluster.append(item)
        if cluster: clusters.append(cluster)
        for group in clusters:
            ranked=sorted((a for _,a in group),key=lambda a:({"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1}.get(str(a.get("severity","")).upper(),0)),reverse=True)
            parent=ranked[0].copy()
            timestamps=[t for t,_ in group]
            digest=hashlib.sha256(repr((key,timestamps[0].isoformat())).encode()).hexdigest()[:12].upper()
            # CLUESTREAM fix (AUD-DET-05): merge evidence from every merged alert instead of
            # keeping only the parent's; otherwise explain/timeline silently drop matched events.
            merged_evidence=[]
            seen_ids=set()
            for a in sorted((a for _,a in group),key=lambda x:x.get("timestamp") or ""):
                for evref in a.get("evidence",[]) or []:
                    marker=evref.get("event_id") if isinstance(evref,dict) else str(evref)
                    if marker not in seen_ids:
                        seen_ids.add(marker)
                        merged_evidence.append(evref)
            if merged_evidence:
                parent["evidence"]=merged_evidence
            parent["evidence_count"]=len(merged_evidence)
            first_seen=min(timestamps).isoformat()
            parent.update({"correlation_id":digest,"is_parent":True,"occurrence_count":len(group),
                           "first_seen":first_seen,"last_seen":max(timestamps).isoformat(),
                           "timestamp":first_seen})
            if len(group)>1:
                parent["related_alerts"]=[{"alert_type":a.get("alert_type"),"severity":a.get("severity"),"timestamp":a.get("timestamp"),"description":a.get("description","")} for a in ranked[1:]]
            result.append(parent)
    result.extend(passthrough)
    result.sort(key=lambda a:({"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1}.get(str(a.get("severity","")).upper(),0),str(a.get("timestamp",""))),reverse=True)
    return result


# Phase 4A: verbatim legacy oracle. The function above is intentionally unchanged;
# this alias exists so future enhanced modes can be compared against the exact
# pre-Phase-4 behaviour without duplicating the implementation.
_deduplicate_alerts_legacy = deduplicate_alerts


# ── Phase 4B4: evidence-aware enhanced deduplication (opt-in only) ───────────

def _identity_from_alert(alert):
    """Reconstruct an EvidenceIdentity from enhanced-mode alert metadata."""
    from .investigation_identity import EvidenceIdentity
    return EvidenceIdentity(
        signature=alert.get("evidence_signature"),
        complete=bool(alert.get("evidence_identity_complete")),
        reason=str(alert.get("evidence_identity_reason") or ""),
        unique_identity_count=int(alert.get("evidence_identity_count") or 0),
        evidence_ref_count=int(alert.get("evidence_ref_count") or 0),
        integrity_digests=tuple(alert.get("evidence_integrity_digests") or ()),
        timestamps=tuple(alert.get("evidence_context_timestamps") or ()),
        signature_method=str(alert.get("signature_method") or "sorted_set"),
        identity_version=int(alert.get("identity_version") or 0),
        underlying_evidence_count=int(alert.get("underlying_evidence_count") or 0),
        multiplicity_complete=bool(alert.get("multiplicity_complete")),
        canonical_key=str(alert.get("evidence_canonical_key") or ""),
    )


def _merge_group(group, reasons):
    """Merge a provably duplicate group without discarding child information."""
    members = [a.copy() for a in group]
    ranks = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    parent = sorted(members, key=lambda a: (
        -ranks.get(str(a.get("severity", "")).upper(), 0),
        -float(a.get("confidence") or 0),
        str(a.get("first_seen") or a.get("timestamp") or "\uffff"),
        str(a.get("alert_id") or ""),
    ))[0].copy()

    all_ids = sorted(str(a.get("alert_id") or "") for a in members)
    parent["is_parent"] = True
    parent["occurrence_count"] = len(members)
    parent["merged_alert_ids"] = all_ids
    parent["child_alert_ids"] = [i for i in all_ids if i != parent.get("alert_id")]
    parent["merged_alerts"] = members
    parent["merged_severities"] = sorted({str(a.get("severity") or "") for a in members})
    parent["severity_conflict"] = len(parent["merged_severities"]) > 1
    parent["merged_rationales"] = [str(a.get("rationale") or "") for a in members]
    parent["detection_provenance"] = [
        {"alert_id": a.get("alert_id"), "alert_type": a.get("alert_type"),
         "sigma": a.get("sigma"), "rationale": a.get("rationale")}
        for a in members
    ]
    mitre = {}
    for a in members:
        block = a.get("mitre_attack") or {}
        tid = block.get("id")
        if tid and tid not in mitre:
            mitre[tid] = dict(block)
    parent["merged_mitre_mappings"] = [mitre[k] for k in sorted(mitre)]
    parent["dedup_rationale"] = sorted(set(reasons))

    merged_evidence, seen = [], set()
    for a in sorted(members, key=lambda x: str(x.get("timestamp") or "")):
        for evref in a.get("evidence") or []:
            marker = evref.get("event_id") if isinstance(evref, dict) else str(evref)
            if marker not in seen:
                seen.add(marker)
                merged_evidence.append(evref)
    if merged_evidence:
        parent["evidence"] = merged_evidence
    parent["evidence_count"] = len(parent.get("evidence") or [])
    parent["merged_evidence_count"] = len(merged_evidence)

    stamps = [t for a in members for t in (a.get("first_seen"), a.get("last_seen"), a.get("timestamp")) if t]
    if stamps:
        parent["first_seen"] = min(stamps)
        parent["last_seen"] = max(stamps)
        parent["timestamp"] = parent["first_seen"]
    return parent


def deduplicate_alerts_enhanced(alerts, window_minutes=DEFAULT_WINDOW_MINUTES, config=None):
    """Opt-in evidence-aware dedup. Only complete, verified duplicates merge."""
    from .identity_store import IdentityStore, new_identity_path
    from .investigation_identity import (
        TRUE_DUPLICATE, EvidenceIdentityIndex, classify_alerts,
    )

    if not alerts:
        return []
    cfg = dict(config or {})
    store = None
    try:
        store = IdentityStore(
            new_identity_path(component="enhanced_dedup",
                              debug=bool(cfg.get("debug_identity_lifecycle", False))),
            max_rows=int(cfg.get("max_identity_rows", 1_000_000)),
            max_mb=int(cfg.get("max_identity_spool_mb", 256)),
            batch_size=int(cfg.get("identity_batch_size", 5000)),
            debug=bool(cfg.get("debug_identity_lifecycle", False)),
            component="enhanced_dedup",
        )
    except Exception:
        store = None   # identity enrichment is best-effort; never merge without it
    index = EvidenceIdentityIndex(
        max_alerts=int(cfg.get("max_identity_index_entries", 10000)), store=store,
    )
    primary: BaseException | None = None
    try:
        groups = []
        by_id = {}
        for alert in sorted(alerts, key=lambda a: str(a.get("alert_id") or "")):
            identity = _identity_from_alert(alert)
            match = None
            match_reason = ""
            lookup_error = ""
            if identity.complete and identity.canonical_key:
                try:
                    candidate_ids = index.candidates(identity)
                except Exception as exc:
                    # Lookup failure must never drop the alert or imply a classification.
                    candidate_ids = []
                    lookup_error = f"identity_lookup_failed:{type(exc).__name__}"
                for candidate_id in candidate_ids:
                    other = by_id.get(candidate_id)
                    if other is None:
                        continue
                    kind, reason = classify_alerts(other["representative"], alert,
                                                   _identity_from_alert(other["representative"]),
                                                   identity, window_minutes)
                    if kind == TRUE_DUPLICATE:
                        match, match_reason = other, reason
                        break
            if match is not None:
                match["members"].append(alert.copy())
                match["reasons"].append(match_reason)
                continue
            group = {"representative": alert.copy(), "members": [alert.copy()], "reasons": []}
            if lookup_error:
                group["representative"]["dedup_lookup_failure"] = lookup_error
                group["members"][0]["dedup_lookup_failure"] = lookup_error
            groups.append(group)
            aid = str(alert.get("alert_id") or "")
            by_id[aid] = group
            if identity.complete and identity.canonical_key:
                index.add(aid, identity)  # failure leaves the alert separate, never Independent
        result = [_merge_group(g["members"], g["reasons"]) for g in groups]
        result.sort(key=lambda a: (
            ranks_sort(str(a.get("severity", ""))), str(a.get("timestamp", ""))), reverse=True)
        return result
    except BaseException as exc:
        primary = exc
        raise
    finally:
        _close_identity_store(store, primary)


def ranks_sort(severity: str) -> int:
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(severity.upper(), 0)
