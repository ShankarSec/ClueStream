"""
CLUESTREAM Phase 6 — offline multi-source and asset intelligence.

Conservative, evidence-backed entity observation, resolution, relationship and
exposure modelling. IP, username or hostname similarity alone is never treated
as proof that two observations describe the same asset or user.
"""
from __future__ import annotations

import hashlib
import ipaddress
from collections import defaultdict
from datetime import datetime
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

MAX_OBSERVATIONS = 5000
MAX_ENTITIES = 1000
MAX_RELATIONSHIPS = 1000
STABLE_KEYS = ("agent_id", "asset_id", "host_id", "mac", "cloud_resource_id", "machine_id")
SOURCE_KEYS = ("raw_format", "parser", "source_file")


def _clean(value: Any) -> Optional[str]:
    if value in (None, "", "None", "Unknown", "unknown"):
        return None
    return str(value).strip()


def _canonical_ip(value: Any) -> Optional[str]:
    text = _clean(value)
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _canonical_mac(value: Any) -> Optional[str]:
    text = _clean(value)
    if not text:
        return None
    normalized = text.replace("-", ":").lower()
    if len(normalized) == 17 and all(len(p) == 2 for p in normalized.split(":")):
        return normalized
    return None


def _source_category(record: Dict[str, Any]) -> str:
    norm = record.get("norm") or {}
    for key in SOURCE_KEYS:
        value = _clean(norm.get(key))
        if value:
            return value.lower()
    return _clean(record.get("source_file")) or _clean(record.get("source")) or "unknown"


@dataclass
class EntityObservation:
    observation_id: str
    raw_identifiers: Dict[str, str]
    canonical: Dict[str, str]
    source_category: str
    source_ref: Dict[str, Any]
    timestamp: Optional[str]
    methodology: str
    missing: List[str] = field(default_factory=list)


def _collect(record: Dict[str, Any]) -> Dict[str, str]:
    raw: Dict[str, str] = {}
    norm = record.get("norm") or {}
    extra = record.get("extra") or {}
    candidates = ("hostname", "host", "fqdn", "source_ip", "dest_ip", "src_ip", "dst_ip",
                  "username", "user", "domain", "user_domain", "uid", "gid", "sid",
                  "process", "process_name", "process_id", "service", "port", "protocol",
                  "mac", "agent_id", "asset_id", "host_id", "cloud_resource_id", "machine_id",
                  "cloud_provider", "os", "operating_system")
    for key in candidates:
        value = _clean(record.get(key))
        if value is None:
            value = _clean(norm.get(key))
        if value is None:
            value = _clean(extra.get(key))
        if value is not None:
            raw[key] = value
    return raw


def _canonicalize(raw: Dict[str, str]) -> Tuple[Dict[str, str], List[str]]:
    canonical: Dict[str, str] = {}
    missing: List[str] = []
    for key in STABLE_KEYS:
        if key in raw:
            value = _canonical_mac(raw[key]) if key == "mac" else raw[key]
            if value:
                canonical[key] = value
    for key in ("hostname", "host", "fqdn"):
        if key in raw:
            canonical["hostname"] = raw[key].lower().rstrip(".")
            break
    for key in ("source_ip", "dest_ip", "src_ip", "dst_ip"):
        if key in raw:
            value = _canonical_ip(raw[key])
            if value:
                canonical.setdefault("ip_addresses", value)
    for key in ("username", "user"):
        if key in raw:
            canonical["user"] = raw[key]
    for key in ("process", "process_name"):
        if key in raw:
            canonical["process"] = raw[key].lower()
    for key in ("service",):
        if key in raw:
            canonical["service"] = raw[key].lower()
    for key in ("uid", "gid", "sid", "domain", "user_domain", "cloud_provider", "os", "operating_system"):
        if key in raw:
            canonical[key] = raw[key]
    if not any(k in canonical for k in STABLE_KEYS):
        missing.append("no stable asset identifier observed")
    if not canonical.get("hostname"):
        missing.append("no hostname observed")
    if not canonical.get("ip_addresses"):
        missing.append("no valid IP address observed")
    return canonical, sorted(set(missing))


def _observation_ref(record: Dict[str, Any]) -> Dict[str, Any]:
    evidence = record.get("evidence") or []
    first = evidence[0] if evidence and isinstance(evidence[0], dict) else {}
    raw_stamp = _clean(record.get("timestamp")) or _clean(record.get("first_seen"))
    valid_stamp = None
    if raw_stamp:
        try:
            text = raw_stamp[:-1] + "+00:00" if raw_stamp.endswith("Z") else raw_stamp
            datetime.fromisoformat(text)
            valid_stamp = raw_stamp
        except ValueError:
            valid_stamp = None
    return {
        "event_id": _clean(record.get("event_id")) or _clean(first.get("event_id")) or "",
        "alert_id": _clean(record.get("alert_id")) or "",
        "source_file": _clean(first.get("source_file")) or _clean(record.get("source_file")) or "",
        "line_number": first.get("line_number") or record.get("line_number"),
        "timestamp": valid_stamp,
        "raw_timestamp": raw_stamp,
    }


def _observation_id(group: str, index: int, ref: Dict[str, Any]) -> str:
    basis = f"{group}|{index}|{ref.get('event_id')}|{ref.get('alert_id')}|{ref.get('line_number')}"
    return "OBS-" + hashlib.sha256(basis.encode()).hexdigest()[:12].upper()


def extract_observations(alerts: Iterable[Dict[str, Any]],
                         events: Optional[Iterable[Dict[str, Any]]] = None) -> Dict[str, Any]:
    rows = []
    for group, source in (("alert", list(alerts or [])), ("event", list(events or []))):
        for idx, record in enumerate(source):
            raw = _collect(record)
            if not raw:
                continue
            canonical, missing = _canonicalize(raw)
            ref = _observation_ref(record)
            rows.append(EntityObservation(
                observation_id=_observation_id(group, idx, ref),
                raw_identifiers=raw, canonical=canonical,
                source_category=_source_category(record), source_ref=ref,
                timestamp=ref.get("timestamp"),
                methodology="original values preserved; canonical values derived from stable identifiers where present",
                missing=missing,
            ))
    truncated = len(rows) > MAX_OBSERVATIONS
    rows = rows[:MAX_OBSERVATIONS]
    return {"observations": [o.__dict__ for o in rows], "count": len(rows), "truncated": truncated,
            "limits": {"max_observations": MAX_OBSERVATIONS}}


def _stable_key(canonical: Dict[str, str]) -> Optional[Tuple[str, str]]:
    for key in STABLE_KEYS:
        if key in canonical:
            return (key, canonical[key])
    return None


def resolve_entities(observation_result: Dict[str, Any]) -> Dict[str, Any]:
    """Conservative resolution: only exact stable identifiers may merge observations."""
    groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    unresolved: List[Dict[str, Any]] = []
    for obs in observation_result.get("observations", []):
        key = _stable_key(obs.get("canonical") or {})
        if key:
            groups[key].append(obs)
        else:
            unresolved.append(obs)
    entities = []
    for (kind, value), members in sorted(groups.items()):
        if len(entities) >= MAX_ENTITIES:
            break
        ids = sorted({m["observation_id"] for m in members})
        conflicts = sorted({str(v) for m in members for k, v in (m.get("raw_identifiers") or {}).items()
                            if k in ("hostname", "mac", "username") and k in
                            {kk for other in members for kk in (other.get("raw_identifiers") or {})}
                            and len({str((o.get("raw_identifiers") or {}).get(k)) for o in members if
                                     (o.get("raw_identifiers") or {}).get(k)}) > 1})
        refs = [m.get("source_ref") for m in members if m.get("source_ref")]
        stamps = sorted({str(r.get("timestamp")) for r in refs if r.get("timestamp")})
        entities.append({
            "entity_id": "ENT-" + hashlib.sha256(f"{kind}|{value}".encode()).hexdigest()[:12].upper(),
            "status": "resolved",
            "basis": f"exact stable identifier {kind}",
            "canonical_identifier": {kind: value},
            "original_identifiers": sorted({f"{k}={v}" for m in members for k, v in (m.get("raw_identifiers") or {}).items()}),
            "observation_ids": ids,
            "evidence": refs,
            "first_seen": stamps[0] if stamps else None,
            "last_seen": stamps[-1] if stamps else None,
            "conflicts": conflicts,
            "confidence": "high" if kind in ("agent_id", "machine_id", "asset_id") else "moderate",
            "explanation": (
                f"Observations are associated with the same asset because the stable {kind} identifier matches; "
                "other identifiers are retained and conflicts are preserved."
            ),
        })
    for obs in unresolved:
        if len(entities) >= MAX_ENTITIES:
            break
        entities.append({
            "entity_id": obs["observation_id"].replace("OBS-", "UNRES-", 1),
            "status": "unresolved",
            "basis": "no stable asset identifier",
            "canonical_identifier": dict(obs.get("canonical") or {}),
            "original_identifiers": sorted(f"{k}={v}" for k, v in (obs.get("raw_identifiers") or {}).items()),
            "observation_ids": [obs["observation_id"]],
            "evidence": [obs.get("source_ref")],
            "first_seen": obs.get("timestamp"), "last_seen": obs.get("timestamp"),
            "conflicts": [], "confidence": "low",
            "explanation": "Identity could not be resolved because no stable identifier was observed; no merge performed.",
        })
    return {"entities": entities, "resolved_count": sum(1 for e in entities if e["status"] == "resolved"),
            "unresolved_count": sum(1 for e in entities if e["status"] == "unresolved"),
            "limits": {"max_entities": MAX_ENTITIES}}


# ── Phase 6C — user and service intelligence ────────────────────────────────

def _dedup_refs(refs: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen, out = set(), []
    for ref in refs:
        key = (str(ref.get("event_id") or ""), str(ref.get("alert_id") or ""),
               str(ref.get("source_file") or ""), str(ref.get("line_number") or ""))
        if key not in seen:
            seen.add(key)
            out.append(ref)
    return out[:10]


def build_user_intelligence(observation_result: Dict[str, Any]) -> Dict[str, Any]:
    users: Dict[str, Dict[str, Any]] = {}
    for obs in observation_result.get("observations", []):
        raw = obs.get("raw_identifiers") or {}
        user = raw.get("username") or raw.get("user")
        if not user:
            continue
        domain = raw.get("domain") or raw.get("user_domain") or ""
        key_user = f"{domain}\\{user}" if domain else user
        entry = users.setdefault(key_user, {"identity": key_user, "username": user, "domain": domain,
                                            "sid": raw.get("sid"), "uid": raw.get("uid"), "gid": raw.get("gid"),
                                            "hosts": set(), "services": set(), "observation_ids": [], "evidence": []})
        for value in (raw.get("hostname"), raw.get("host")):
            if value:
                entry["hosts"].add(value)
        if raw.get("service"):
            entry["services"].add(raw["service"])
        entry["observation_ids"].append(obs["observation_id"])
        entry["evidence"].append(obs.get("source_ref") or {})
    result = []
    for key, entry in sorted(users.items()):
        result.append({
            "identity": key, "username": entry["username"], "domain": entry["domain"],
            "sid": entry["sid"], "uid": entry["uid"], "gid": entry["gid"],
            "hosts": sorted(entry["hosts"]), "services": sorted(entry["services"]),
            "session_observations": len(entry["observation_ids"]),
            "observation_ids": sorted(set(entry["observation_ids"])),
            "evidence": _dedup_refs(entry["evidence"]),
            "status": "observed",
            "limitation": "identical usernames in different domains are not merged",
        })
    return {"users": result[:MAX_ENTITIES], "count": len(result), "limits": {"max_users": MAX_ENTITIES}}


def build_service_intelligence(observation_result: Dict[str, Any]) -> Dict[str, Any]:
    services: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
    for obs in observation_result.get("observations", []):
        raw = obs.get("raw_identifiers") or {}
        name = raw.get("service")
        if not name:
            continue
        host = raw.get("hostname") or raw.get("host") or ""
        key = (name.lower(), host.lower(), str(raw.get("port") or ""), str(raw.get("protocol") or ""))
        entry = services.setdefault(key, {"name": name, "host": host, "port": raw.get("port"),
                                          "protocol": raw.get("protocol"), "account": raw.get("username") or raw.get("user"),
                                          "process": raw.get("process") or raw.get("process_name"),
                                          "evidence": [], "observation_ids": []})
        entry["evidence"].append(obs.get("source_ref") or {})
        entry["observation_ids"].append(obs["observation_id"])
    out = []
    for (name, host, port, protocol), entry in sorted(services.items()):
        out.append({
            "service": name, "host": host, "port": port, "protocol": protocol,
            "service_account": entry["account"], "process": entry["process"],
            "status": "observed" if entry["process"] or entry["account"] else "inferred",
            "basis": "service name observed in telemetry; port alone is not treated as proof",
            "observation_ids": sorted(set(entry["observation_ids"])),
            "evidence": _dedup_refs(entry["evidence"]),
        })
    return {"services": out[:MAX_ENTITIES], "count": len(out), "limits": {"max_services": MAX_ENTITIES}}


# ── Phase 6D/6E — cross-source correlation and relationships ─────────────────

def build_cross_source_relationships(observation_result: Dict[str, Any]) -> Dict[str, Any]:
    groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for obs in observation_result.get("observations", []):
        canonical = obs.get("canonical") or {}
        for key in STABLE_KEYS:  # stable identifiers only; avoid duplicate cross-source links
            value = canonical.get(key)
            if value:
                groups[(key, str(value))].append(obs)
    relationships = []
    for (kind, value), members in sorted(groups.items()):
        if len(relationships) >= MAX_RELATIONSHIPS:
            break
        sources = sorted({m.get("source_category") for m in members if m.get("source_category")})
        if len(members) < 2 or len(sources) < 2:
            continue
        refs = _dedup_refs([m.get("source_ref") or {} for m in members])
        relationships.append({
            "relationship_id": "XSOURCE-" + hashlib.sha256(f"{kind}|{value}".encode()).hexdigest()[:12].upper(),
            "type": "cross_source_entity",
            "source_entity": f"{kind}:{value}", "destination_entity": "investigation",
            "matching_attribute": kind, "source_categories": sources,
            "temporal_relationship": "same investigation window; no ordering inferred",
            "methodology": "two or more distinct source categories report the same canonical entity",
            "status": "inferred",
            "evidence": refs,
            "confidence_limitation": "shared entity is not proof of the same underlying asset or user",
        })
    return {"relationships": relationships, "count": len(relationships)}


def build_asset_relationships(entity_result: Dict[str, Any],
                              observation_result: Dict[str, Any]) -> Dict[str, Any]:
    seen: Set[Tuple[str, str, str]] = set()
    out: List[Dict[str, Any]] = []
    for entity in entity_result.get("entities", []):
        eid = entity["entity_id"]
        for obs_id in entity.get("observation_ids", []):
            obs = next((o for o in observation_result.get("observations", []) if o["observation_id"] == obs_id), None)
            if not obs:
                continue
            canonical = obs.get("canonical") or {}
            targets = []
            if canonical.get("hostname"):
                targets.append(("resolves_to_host", f"host:{canonical['hostname']}"))
            if canonical.get("ip_addresses"):
                targets.append(("observed_at_address", f"ip:{canonical['ip_addresses']}"))
            if canonical.get("service"):
                targets.append(("runs_service", f"service:{canonical['service']}"))
            for kind, target in targets:
                if target == eid or (kind, eid, target) in seen:
                    continue
                seen.add((kind, eid, target))
                if len(out) >= MAX_RELATIONSHIPS:
                    break
                out.append({
                    "relationship_id": "REL-" + hashlib.sha256(f"{kind}|{eid}|{target}".encode()).hexdigest()[:12].upper(),
                    "type": kind, "source_entity": eid, "destination_entity": target,
                    "status": "observed" if kind != "observed_at_address" else "inferred",
                    "evidence": _dedup_refs([obs.get("source_ref") or {}]),
                    "observation_time": obs.get("timestamp"),
                    "confidence_rationale": "derived from canonical identifiers in one preserved observation",
                    "methodology": kind,
                    "limitations": "IP observation is time-bounded and not a permanent identity" if kind == "observed_at_address" else "",
                })
    return {"relationships": out, "count": len(out), "limits": {"max_relationships": MAX_RELATIONSHIPS}}


# ── Phase 6F/6G — exposure context and explanations ─────────────────────────

def build_exposure_context(entity_result: Dict[str, Any], relationship_result: Dict[str, Any],
                           user_result: Dict[str, Any], service_result: Dict[str, Any]) -> Dict[str, Any]:
    rels_by_entity: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for rel in relationship_result.get("relationships", []):
        rels_by_entity[rel["source_entity"]].append(rel)
    assets = []
    for entity in entity_result.get("entities", []):
        eid = entity["entity_id"]
        rels = rels_by_entity.get(eid, [])
        services = sorted({r["destination_entity"] for r in rels if r["type"] == "runs_service"})
        addresses = sorted({r["destination_entity"] for r in rels if r["type"] == "observed_at_address"})
        public = [a for a in addresses if a.startswith("ip:")]
        assets.append({
            "entity_id": eid,
            "status": entity["status"],
            "category": "unknown",  # never invented business criticality
            "observed_services": services,
            "associated_users": [u["identity"] for u in user_result.get("users", [])
                                 if eid in str(u.get("observation_ids"))][:20],
            "network_observations": addresses,
            "exposure": "observed" if public else "unknown",
            "exposure_basis": "public IP observed in evidence" if public else "no exposure evidence",
            "first_seen": entity.get("first_seen"), "last_seen": entity.get("last_seen"),
            "identity_certainty": entity.get("confidence"),
            "evidence_count": len(entity.get("evidence") or []),
            "conflicts": entity.get("conflicts", []),
            "missing_information": ["asset category not observed"] if entity["status"] == "unresolved" else [],
            "explanation": entity.get("explanation", ""),
        })
    return {"assets": assets[:MAX_ENTITIES], "count": len(assets),
            "service_count": service_result.get("count", 0)}


def build_asset_intelligence(alerts: Iterable[Dict[str, Any]],
                             events: Optional[Iterable[Dict[str, Any]]] = None) -> Dict[str, Any]:
    observations = extract_observations(alerts, events)
    entities = resolve_entities(observations)
    users = build_user_intelligence(observations)
    services = build_service_intelligence(observations)
    cross_source = build_cross_source_relationships(observations)
    relationships = build_asset_relationships(entities, observations)
    exposure = build_exposure_context(entities, relationships, users, services)
    return {
        "observations": observations,
        "entities": entities,
        "users": users,
        "services": services,
        "cross_source": cross_source,
        "relationships": relationships,
        "exposure": exposure,
        "explanations": [e.get("explanation") for e in entities.get("entities", []) if e.get("explanation")],
        "limits": {"max_observations": MAX_OBSERVATIONS, "max_entities": MAX_ENTITIES,
                   "max_relationships": MAX_RELATIONSHIPS},
    }
