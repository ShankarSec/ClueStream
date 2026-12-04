"""
CLUESTREAM — Phase 4A evidence identity and three-way alert classification.

This module is deliberately NOT wired into the analysis pipeline in Phase 4A.
It introduces the identity model, bounded indexes and classification used by
Phase 4B+; production deduplication remains the verbatim legacy implementation.

Identity fields (stable):
  event_id + full recorded source_file + source_record_number/line_number + parser provenance
Context (not identity):
  timestamp
Integrity (not identity until stability is proven):
  raw_sha256
"""
from __future__ import annotations

import ipaddress
from collections import OrderedDict, deque
from contextvars import ContextVar, Token
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from typing import Any, Deque, Dict, Iterable, List, Optional, Tuple

TRUE_DUPLICATE = "TRUE_DUPLICATE"
RELATED = "RELATED"
INDEPENDENT = "INDEPENDENT"


@dataclass(frozen=True)
class EventIdentity:
    event_id: str
    source_ref: str
    record_ref: str
    provenance: str

    @property
    def key(self) -> Tuple[str, str, str, str]:
        return (self.event_id, self.source_ref, self.record_ref, self.provenance)


@dataclass(frozen=True)
class EvidenceIdentity:
    signature: Optional[str]
    complete: bool
    reason: str
    unique_identity_count: int
    evidence_ref_count: int
    integrity_digests: Tuple[str, ...]
    timestamps: Tuple[str, ...]
    signature_method: str = "sorted_set"
    identity_version: int = 1
    underlying_evidence_count: int = 0
    multiplicity_complete: bool = False
    canonical_key: str = ""   # authoritative identity string; digest is only an output signature


def _as_dict(event: Any) -> Dict[str, Any]:
    return event if isinstance(event, dict) else event.to_dict()


def _event_identity(event: Any) -> Optional[EventIdentity]:
    """Return a stable identity, or None when it cannot be established reliably."""
    d = _as_dict(event)
    norm = d.get("norm") or {}
    event_id = str(d.get("event_id") or norm.get("event_id") or "").strip()
    source = str(d.get("source_file") or norm.get("source_file") or "").strip()
    record = norm.get("source_record_number") or d.get("line_number") or norm.get("line_number")
    # Source identity must not be a bare basename: two directories may both hold auth.log.
    if "/" not in source and "\\" not in source:
        return None
    if not event_id or record in (None, ""):
        return None
    provenance = "|".join(str(norm.get(k) or "") for k in ("parser", "raw_format", "vendor", "product"))
    if not provenance.strip("|"):
        return None  # required provenance is missing -> identity cannot be proven
    return EventIdentity(event_id, source, str(record), provenance)


def event_identity_string(event: Any) -> Optional[str]:
    """Full canonical identity string for streaming accumulators (Sigma)."""
    identity = _event_identity(event)
    return None if identity is None else "~".join(identity.key)


def attach_derived_incomplete_identity(alert: Dict[str, Any], reason: str = "derived_from_child_previews") -> None:
    """Mark alerts whose evidence is derived from child previews as incomplete."""
    if not is_enrichment_enabled():
        return
    alert.update({
        "evidence_signature": None,
        "signature_method": "sorted_set",
        "identity_version": 1,
        "evidence_identity_complete": False,
        "evidence_identity_reason": reason,
        "evidence_identity_count": 0,
        "evidence_ref_count": len(alert.get("evidence") or []),
        "evidence_preview_count": len(alert.get("evidence") or []),
        "underlying_evidence_count": 0,
        "multiplicity_complete": False,
        "evidence_multiplicity": None,
        "evidence_integrity_digests": [],
        "evidence_context_timestamps": [],
    })


def _incomplete(reason: str, ref_count: int = 0) -> EvidenceIdentity:
    return EvidenceIdentity(None, False, reason, 0, ref_count, (), ())


def build_evidence_identity(events: Optional[Iterable[Any]], *, complete: bool,
                            reason: str = "") -> EvidenceIdentity:
    """Build a deterministic, bounded evidence identity from a COMPLETE match set.

    ``complete`` must be supplied by the detector; a truncated preview passed as
    complete is unsupported and callers must not do it. This function never
    includes raw_sha256 in the signature — it is retained only as an integrity
    attribute for later investigation.
    """
    items = list(events or [])
    if not complete:
        return _incomplete(reason or "evidence_source_incomplete", len(items))
    if not items:
        return _incomplete("no_evidence_events", 0)

    keys: List[Tuple[str, str, str, str]] = []
    digests: List[str] = []
    timestamps: List[str] = []
    for event in items:
        identity = _event_identity(event)
        if identity is None:
            return _incomplete("unstable_event_identity", len(items))
        keys.append(identity.key)
        d = _as_dict(event)
        digests.append(str(d.get("raw_sha256") or ""))
        stamp = d.get("timestamp") or (d.get("norm") or {}).get("timestamp")
        timestamps.append(str(stamp) if stamp else "")

    unique = sorted(set(keys))
    canonical_key = "|".join("~".join(k) for k in unique)
    signature = sha256(canonical_key.encode("utf-8")).hexdigest()
    return EvidenceIdentity(signature, True, "", len(unique), len(items),
                            tuple(sorted(set(digests))), tuple(sorted(set(timestamps))),
                            "sorted_set", 1, len(items), True, canonical_key)


def _canonical(value: Any, kind: str) -> str:
    if value in (None, "", "None", "Unknown"):
        return ""
    text = str(value).strip()
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(text))
        except ValueError:
            return text  # preserve non-IP identifiers verbatim
    if kind == "host":
        return text.lower().rstrip(".")
    return text  # usernames stay case-sensitive


def detection_identity(alert: Dict[str, Any]) -> Tuple[str, ...]:
    """Identity of the *detection*, independent of its evidence set."""
    sigma = alert.get("sigma") or {}
    rule_id = str(sigma.get("rule_id") or "")
    mitre = alert.get("mitre_attack") or {}
    return (
        str(alert.get("alert_type") or ""),
        rule_id,
        _canonical(alert.get("source_ip"), "ip"),
        _canonical(alert.get("dest_ip"), "ip"),
        _canonical(alert.get("username"), "user"),
        _canonical(alert.get("hostname"), "host"),
        str(mitre.get("id") or ""),
    )


def _parse_context(stamp: str) -> Optional[datetime]:
    if not stamp:
        return None
    try:
        text = stamp[:-1] + "+00:00" if stamp.endswith("Z") else stamp
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _within_context_window(a: EvidenceIdentity, b: EvidenceIdentity,
                           window_minutes: Optional[int]) -> bool:
    if window_minutes is None:
        return True
    times_a = [t for t in (_parse_context(s) for s in a.timestamps) if t]
    times_b = [t for t in (_parse_context(s) for s in b.timestamps) if t]
    if not times_a or not times_b:
        return False  # time cannot be established -> uncertainty, not a proven duplicate
    gap = max(min(times_a) - max(times_b), min(times_b) - max(times_a), timedelta(0))
    return gap <= timedelta(minutes=max(0, window_minutes))


def classify_alerts(a: Dict[str, Any], b: Dict[str, Any],
                    evidence_a: EvidenceIdentity, evidence_b: EvidenceIdentity,
                    window_minutes: Optional[int] = None) -> Tuple[str, str]:
    """Three-way classification with explicit reasons (Phase 4B4 authoritative)."""
    from .correlation import _canonical_host, _canonical_ip, _canonical_user, _identity_conflict

    if not evidence_a.complete or not evidence_b.complete:
        reason = "incomplete_evidence_identity:" + (evidence_a.reason or evidence_b.reason)
        return RELATED, reason
    if (evidence_a.signature_method, evidence_a.identity_version) != (
            evidence_b.signature_method, evidence_b.identity_version):
        return RELATED, "mixed_signature_methods_or_versions"
    if not evidence_a.canonical_key or not evidence_b.canonical_key:
        return RELATED, "canonical_identity_unavailable"
    id_a, id_b = detection_identity(a), detection_identity(b)
    if evidence_a.canonical_key != evidence_b.canonical_key:
        if not any(id_a) or not any(id_b):
            return RELATED, "detection_identity_missing_or_different"
        if id_a == id_b:
            return RELATED, "same_detection_different_complete_evidence"
        return INDEPENDENT, "no_shared_detection_or_evidence_identity"
    # Canonical identity is authoritative; a conflicting/missing signature is a
    # metadata inconsistency and must never be silently accepted as a duplicate.
    if not evidence_a.signature or not evidence_b.signature:
        return RELATED, "signature_metadata_missing"
    if evidence_a.signature != evidence_b.signature:
        return RELATED, "signature_metadata_mismatch"
    if not any(id_a) or not any(id_b) or id_a != id_b:
        return RELATED, "detection_identity_missing_or_different"
    if not evidence_a.multiplicity_complete or not evidence_b.multiplicity_complete:
        return RELATED, "incomplete_multiplicity"
    if evidence_a.underlying_evidence_count != evidence_b.underlying_evidence_count:
        return RELATED, "different_evidence_multiplicity"
    victim_a, victim_b = _canonical_ip(a.get("dest_ip")), _canonical_ip(b.get("dest_ip"))
    if victim_a and victim_b and victim_a != victim_b:
        return RELATED, "different_victim_asset"
    users_a = {_canonical_user(a.get("username")) or ""} - {""}
    users_b = {_canonical_user(b.get("username")) or ""} - {""}
    hosts_a = {_canonical_host(a.get("hostname")) or ""} - {""}
    hosts_b = {_canonical_host(b.get("hostname")) or ""} - {""}
    if _identity_conflict(users_a, hosts_a, users_b, hosts_b):
        return RELATED, "conflicting_user_or_asset_identity"
    if not _within_context_window(evidence_a, evidence_b, window_minutes):
        return RELATED, "outside_time_window_or_unknown_timestamp"
    return TRUE_DUPLICATE, "same_detection_identity_and_complete_canonical_evidence_identity"


# Phase 4B5: enrichment is per-analysis context, never mutable process-global state.
# Each analysis sets its own value and resets the exact token in a finally block.
_enrichment: ContextVar[bool] = ContextVar("cluestream_enrichment", default=False)


def set_enrichment_enabled(enabled: bool) -> Token:
    return _enrichment.set(bool(enabled))


def reset_enrichment(token: Token) -> None:
    """Restore the previous context value; safe for nested/concurrent analyses."""
    try:
        _enrichment.reset(token)
    except (ValueError, RuntimeError):
        pass  # token from another context must never mask the analysis result


def is_enrichment_enabled() -> bool:
    return _enrichment.get()


def attach_evidence_identity(alert: Dict[str, Any], evidence_events: Optional[Iterable[Any]], *,
                             source_complete: bool = False, reason: str = "",
                             identity_events: Optional[Iterable[Any]] = None) -> None:
    """Attach additive identity metadata to an alert when enrichment is enabled.

    ``source_complete`` must be asserted by the detector. Detectors that pass a
    truncated preview leave it False, so their alerts can never qualify as true
    duplicates. This function never changes existing alert fields.
    """
    if not is_enrichment_enabled():
        return
    preview = list(evidence_events or [])
    # identity_events is the COMPLETE matched-event collection supplied by the
    # detector; the display preview may be a truncated slice of it.
    identity = build_evidence_identity(
        identity_events if identity_events is not None else preview,
        complete=source_complete, reason=reason,
    )
    alert.update({
        "evidence_signature": identity.signature,
        "evidence_canonical_key": identity.canonical_key,
        "signature_method": identity.signature_method,
        "identity_version": identity.identity_version,
        "evidence_identity_complete": identity.complete,
        "evidence_identity_reason": identity.reason,
        "evidence_identity_count": identity.unique_identity_count,
        "evidence_ref_count": identity.evidence_ref_count,
        "evidence_preview_count": len(preview),
        "underlying_evidence_count": identity.underlying_evidence_count,
        "multiplicity_complete": identity.multiplicity_complete,
        "evidence_multiplicity": (
            identity.underlying_evidence_count - identity.unique_identity_count
            if identity.complete else None
        ),
        "evidence_integrity_digests": list(identity.integrity_digests),
        "evidence_context_timestamps": list(identity.timestamps),
    })


class EvidenceIdentityIndex:
    """Bounded hybrid LRU + SQLite index keyed by the full canonical identity.

    The digest is never used as sole equality proof: SQLite lookup and in-memory
    buckets use ``canonical_key`` (the exact sorted identity string).
    """

    def __init__(self, max_alerts: int = 10000, store=None):
        self.max_alerts = max(1, int(max_alerts))
        self._buckets: "OrderedDict[str, Deque[str]]" = OrderedDict()
        self.store = store
        self.last_failure_reason: str = ""

    def add(self, alert_id: str, identity: EvidenceIdentity) -> bool:
        if not identity.complete or not identity.canonical_key:
            self.last_failure_reason = "incomplete_identity"
            return False
        key = identity.canonical_key
        if self.store is not None:
            try:
                if not self.store.add_index(key, str(alert_id)):
                    self.last_failure_reason = "identity_index_limit_reached"
                    return False
            except Exception as exc:  # IdentitySpoolError or sqlite error
                self.last_failure_reason = f"identity_store_failed: {type(exc).__name__}"
                return False
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = deque(maxlen=self.max_alerts)
            self._buckets[key] = bucket
        bucket.append(str(alert_id))
        self._buckets.move_to_end(key)
        while sum(len(v) for v in self._buckets.values()) > self.max_alerts:
            oldest = next(iter(self._buckets))
            self._buckets[oldest].popleft()
            if not self._buckets[oldest]:
                del self._buckets[oldest]
        self.last_failure_reason = ""
        return True

    def candidates(self, identity: EvidenceIdentity) -> List[str]:
        if not identity.complete or not identity.canonical_key:
            return []
        key = identity.canonical_key
        found = set(self._buckets.get(key, []))
        if self.store is not None:
            try:
                found.update(self.store.index_candidates(key))
            except Exception as exc:
                self.last_failure_reason = f"identity_store_failed: {type(exc).__name__}"
        return sorted(found)

    def __len__(self) -> int:
        return sum(len(v) for v in self._buckets.values())
