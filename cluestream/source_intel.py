"""Offline source-IP intelligence for CLUESTREAM investigations.

This module classifies IP addresses using only local data:

1. Built-in, deterministic IP address properties (IPv4/IPv6, private, public,
   loopback, link-local, multicast, reserved, unspecified, IPv4-mapped IPv6).
2. An optional user-supplied offline JSON dataset (for example an internally
   maintained VPN/Tor/hosting-provider list). No dataset is downloaded and no
   network request is ever made.

Infrastructure classification is NOT maliciousness. A VPN, proxy, Tor exit
node or hosting provider is reported as *infrastructure*, never as malicious
unless the supplied dataset explicitly labels it so. When no dataset is
available, maliciousness is reported as ``not_assessed`` and the limitation is
stated explicitly.

Optional dataset schema (UTF-8 JSON, <= 5 MiB)::

    {
      "source": "Internal network inventory",
      "version": "2026-11-01",
      "last_updated": "2026-11-01T00:00:00Z",
      "license": "internal-use-only",
      "entries": {
        "203.0.113.10": {
          "classification": "hosting_provider",
          "provider": "Example Hosting",
          "malicious": false,
          "evidence": "internal asset register, 2026-11-01"
        }
      }
    }
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .detections._common import _ev_to_dict, _isoformat, _ts
from .ipclass import classify_ip_scope as _unified_scope

MAX_DATASET_BYTES = 5 * 1024 * 1024
_ALLOWED_CLASSIFICATIONS = frozenset({
    "vpn", "proxy", "tor_exit", "hosting_provider", "datacenter",
    "corporate", "residential", "mobile", "unknown",
})


class IntelDatasetError(ValueError):
    """Raised when an offline intelligence dataset is invalid or too large."""


class OfflineIntelDataset:
    """A validated, local-only IP intelligence dataset."""

    def __init__(self, path: str | Path):
        p = Path(path).expanduser()
        if not p.is_file():
            raise IntelDatasetError(f"dataset not found: {p}")
        if p.stat().st_size > MAX_DATASET_BYTES:
            raise IntelDatasetError(f"dataset exceeds {MAX_DATASET_BYTES} bytes: {p}")
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise IntelDatasetError(f"invalid JSON dataset: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
            raise IntelDatasetError("dataset must be an object with an 'entries' object")
        self.path = str(p)
        self.source = str(data.get("source", "unspecified"))
        self.version = str(data.get("version", "unspecified"))
        self.last_updated = str(data.get("last_updated", "unspecified"))
        self.license = str(data.get("license", "unspecified"))
        self.entries = data["entries"]

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        entry = self.entries.get(ip)
        if entry is None:
            return None
        if not isinstance(entry, dict):
            return {"classification": "unknown", "malicious": "not_assessed", "invalid_entry": True}
        result = dict(entry)
        classification = str(entry.get("classification", "unknown"))
        result["classification"] = classification if classification in _ALLOWED_CLASSIFICATIONS else "unknown"
        result["malicious"] = bool(entry["malicious"]) if isinstance(entry.get("malicious"), bool) else "not_assessed"
        return result

    def provenance(self) -> Dict[str, str]:
        return {
            "source": self.source,
            "version": self.version,
            "last_updated": self.last_updated,
            "license": self.license,
            "path": self.path,
            "offline": True,
        }


def _scope(addr) -> str:
    """Unified structural scope (see cluestream.ipclass)."""
    return _unified_scope(addr)


def classify_ip(address: str, dataset: Optional[OfflineIntelDataset] = None) -> Dict[str, Any]:
    """Classify one IP address from local data only.

    Never returns a fabricated reputation. ``malicious`` is ``not_assessed``
    unless an explicit dataset entry says otherwise.
    """
    result: Dict[str, Any] = {
        "ip": str(address),
        "valid": False,
        "version": None,
        "scope": "invalid",
        "is_global": None,
        "infrastructure": "unknown",
        "malicious": "not_assessed",
        "dataset_status": "unavailable" if dataset is None else "available",
        "dataset_provenance": dataset.provenance() if dataset else {
            "source": None, "version": None, "last_updated": None,
            "license": None, "reason": "no offline intelligence dataset supplied",
        },
        "notes": [],
    }
    try:
        addr = ip_address(str(address).strip())
    except ValueError:
        result["notes"].append("not a valid IPv4 or IPv6 address")
        return result

    result["valid"] = True
    result["version"] = addr.version
    result["scope"] = _scope(addr)
    result["is_global"] = bool(addr.is_global)
    result["ip"] = str(addr)
    result["notes"].append("scope derived from local address properties; no network lookup performed")

    if dataset is not None:
        match = dataset.lookup(str(addr))
        if match is not None:
            result["infrastructure"] = match.get("classification", "unknown")
            result["malicious"] = match.get("malicious", "not_assessed")
            result["dataset_match"] = match
        else:
            result["notes"].append("no entry in the supplied offline dataset; reputation not assessed")
    else:
        result["notes"].append(
            "VPN/proxy/Tor/hosting classification requires an explicit offline dataset; none supplied")
    return result


def summarize_sources(
    events: Iterable[Any],
    dataset: Optional[OfflineIntelDataset] = None,
) -> Dict[str, Any]:
    """Aggregate source IPs observed in normalized events (no alerting)."""
    by_ip: Dict[str, Dict[str, Any]] = {}
    total = 0
    for ev in events:
        d = _ev_to_dict(ev)
        ip = d.get("source_ip")
        if not ip:
            continue
        ip = str(ip)
        total += 1
        entry = by_ip.setdefault(ip, {
            "source_ip": ip, "event_count": 0, "usernames": set(),
            "event_types": set(), "first_seen": None, "last_seen": None,
            "source_files": set(),
        })
        entry["event_count"] += 1
        if d.get("username"):
            entry["usernames"].add(str(d["username"]))
        if d.get("event_type"):
            entry["event_types"].add(str(d["event_type"]))
        if d.get("source_file"):
            entry["source_files"].add(str(d["source_file"]))
        ts = _ts(ev)
        if ts is not None:
            if entry["first_seen"] is None or ts < entry["first_seen"]:
                entry["first_seen"] = ts
            if entry["last_seen"] is None or ts > entry["last_seen"]:
                entry["last_seen"] = ts

    sources: List[Dict[str, Any]] = []
    for ip, entry in sorted(by_ip.items(), key=lambda kv: -kv[1]["event_count"]):
        info = classify_ip(ip, dataset)
        sources.append({
            "source_ip": ip,
            "event_count": entry["event_count"],
            "event_types": sorted(entry["event_types"]),
            "usernames": sorted(entry["usernames"]),
            "source_files": sorted(entry["source_files"]),
            "first_seen": _isoformat(entry["first_seen"]),
            "last_seen": _isoformat(entry["last_seen"]),
            "scope": info["scope"],
            "ip_version": info["version"],
            "infrastructure": info["infrastructure"],
            "malicious": info["malicious"],
            "dataset_status": info["dataset_status"],
        })

    return {
        "total_source_events": total,
        "unique_source_ips": len(sources),
        "sources": sources,
        "dataset_provenance": dataset.provenance() if dataset else {
            "source": None, "version": None, "last_updated": None,
            "license": None, "reason": "no offline intelligence dataset supplied",
        },
        "limitations": [
            "Infrastructure class (VPN/proxy/Tor/hosting) is not maliciousness.",
            "No reputation is asserted without an explicit offline dataset.",
            "Timestamps are only compared when both events carry a parseable timestamp.",
        ],
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
