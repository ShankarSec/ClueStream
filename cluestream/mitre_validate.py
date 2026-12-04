"""Offline validation of CLUESTREAM's MITRE ATT&CK mappings.

The validation reference is a compact, pinned extract of the official MITRE
ATT&CK Enterprise **v14.1** STIX release (see the provenance fields in
``cluestream/data/mitre_enterprise_v14.1.json``).  It is loaded from a local
data file: normal CLUESTREAM operation makes **no network calls**.

This module validates IDs, names, tactics and parent/child relationships.  It
deliberately does NOT claim 100% detection accuracy: an existing ID only proves
that a mapping is syntactically and semantically possible, not that the
observed evidence proves the technique was used.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core.constants import MITRE_TACTICS

PINNED_ATTACK_VERSION = "14.1"
_REFERENCE_FILE = Path(__file__).resolve().parent / "data" / f"mitre_enterprise_v{PINNED_ATTACK_VERSION}.json"
_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_PROVENANCE = ("OBSERVED", "CONSISTENT_WITH", "INFERRED")


def load_reference() -> Dict[str, Any]:
    """Load the pinned offline reference (never fetches from the network)."""
    return json.loads(_REFERENCE_FILE.read_text(encoding="utf-8"))


def _slug(tactic: str) -> str:
    return str(tactic).strip().lower().replace(" ", "-").replace("_", "-")


def normalize_provenance(provenance: Optional[str]) -> str:
    """Return a valid provenance label, defaulting to INFERRED.

    OBSERVED and CONSISTENT_WITH are only returned when a caller has explicitly
    supplied them with supporting evidence; heuristic alert-type associations
    are always INFERRED.
    """
    if provenance in ("OBSERVED", "CONSISTENT_WITH"):
        return provenance
    return "INFERRED"


def validate_technique(
    technique_id: str,
    *,
    name: Optional[str] = None,
    tactic: Optional[str] = None,
    parent: Optional[str] = None,
    provenance: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate one technique mapping against the pinned reference.

    Returns a structured result: ``valid``, ``errors``, ``warnings`` and the
    canonical reference fields.  Unknown IDs, bad parents, wrong tactics and
    missing version information are reported rather than silently accepted.
    """
    errors: List[str] = []
    warnings: List[str] = []
    ref = load_reference()
    techs = ref["techniques"]
    canonical: Dict[str, Any] = {}

    if not _TECHNIQUE_RE.match(str(technique_id or "")):
        return {
            "valid": False,
            "technique_id": technique_id,
            "errors": [f"invalid technique ID format: {technique_id!r}"],
            "warnings": warnings,
            "canonical": canonical,
            "provenance": normalize_provenance(provenance),
            "attack_version": PINNED_ATTACK_VERSION,
        }

    entry = techs.get(technique_id)
    if entry is None:
        return {
            "valid": False,
            "technique_id": technique_id,
            "errors": [f"{technique_id} does not exist in pinned ATT&CK Enterprise {PINNED_ATTACK_VERSION}"],
            "warnings": warnings,
            "canonical": canonical,
            "provenance": normalize_provenance(provenance),
            "attack_version": PINNED_ATTACK_VERSION,
        }

    canonical = {
        "id": technique_id,
        "name": entry["name"],
        "tactics": list(entry["tactics"]),
        "parent": entry["parent"],
        "revoked": entry["revoked"],
        "deprecated": entry["deprecated"],
    }
    if entry["revoked"] or entry["deprecated"]:
        warnings.append(f"{technique_id} is revoked/deprecated in {PINNED_ATTACK_VERSION}")

    # Full ATT&CK sub-technique names are "Parent: Child" in older releases;
    # accept either the bare child name or the fully qualified name.
    full_name = entry["name"]
    if entry["parent"] and entry["parent"] in techs:
        full_name = f"{techs[entry['parent']]['name']}: {entry['name']}"
    if name is not None and str(name) not in (entry["name"], full_name):
        errors.append(f"name {name!r} != pinned {full_name!r}")

    if tactic is not None:
        if not tactic:
            errors.append("empty tactic")
        elif _slug(tactic) not in entry["tactics"]:
            errors.append(
                f"tactic {tactic!r} not associated with {technique_id} "
                f"(pinned: {', '.join(entry['tactics'])})"
            )
        elif tactic not in MITRE_TACTICS and tactic.replace("-", " ").title() not in MITRE_TACTICS:
            warnings.append(f"tactic {tactic!r} is not a canonical tactic name in this release")

    if parent is not None and parent != entry["parent"]:
        errors.append(f"parent {parent!r} != pinned parent {entry['parent']!r}")
    if provenance is not None and normalize_provenance(provenance) != provenance:
        errors.append(f"unsupported provenance {provenance!r}")

    return {
        "valid": not errors,
        "technique_id": technique_id,
        "errors": errors,
        "warnings": warnings,
        "canonical": canonical,
        "provenance": normalize_provenance(provenance),
        "attack_version": PINNED_ATTACK_VERSION,
    }


def validate_registry() -> Dict[str, Any]:
    """Validate every built-in technique mapping and alert-type association."""
    # Imported lazily: importing .mitre at module import time is safe, but the
    # extended detections mutate the registry at import time, so import them
    # here to validate the *effective* mappings used at runtime.
    from .mitre import ALERT_MITRE_MAP, TECHNIQUE_REGISTRY
    from importlib import import_module
    import_module(".detections.extended", __package__)  # registers extended mappings

    technique_results: Dict[str, Any] = {}
    for tid, info in sorted(TECHNIQUE_REGISTRY.items()):
        technique_results[tid] = validate_technique(
            tid, name=info.get("name"), tactic=info.get("tactic"), parent=info.get("sub")
        )

    alert_results: Dict[str, Any] = {}
    seen_pairs: Dict[str, List[str]] = {}
    for alert_type, mapping in sorted(ALERT_MITRE_MAP.items()):
        tid = str(mapping.get("id", ""))
        if tid in ("Multiple", "N/A", "Unknown", ""):
            alert_results[alert_type] = {
                "valid": True,
                "unsupported": True,
                "technique_id": tid,
                "errors": [],
                "warnings": ["sentinel/non-ATT&CK identifier: no defensible technique mapping"],
                "provenance": "INFERRED",
                "attack_version": PINNED_ATTACK_VERSION,
            }
            continue
        reg = TECHNIQUE_REGISTRY.get(tid, {})
        alert_results[alert_type] = validate_technique(
            tid,
            name=mapping.get("name") or reg.get("name"),
            tactic=mapping.get("tactic") or reg.get("tactic"),
            parent=reg.get("sub"),
            provenance=mapping.get("provenance"),
        )
        seen_pairs.setdefault(tid, []).append(alert_type)

    # Detect conflicting duplicate mappings (same ID mapped to a different
    # name/tactic by different alert types).
    duplicates: List[Dict[str, Any]] = []
    for tid, types in sorted(seen_pairs.items()):
        if len(types) < 2:
            continue
        names = {str(ALERT_MITRE_MAP[t].get("name", "")) for t in types}
        tactics = {str(ALERT_MITRE_MAP[t].get("tactic", "")) for t in types}
        if len(names) > 1 or len(tactics) > 1:
            duplicates.append({"technique_id": tid, "alert_types": types, "names": sorted(names), "tactics": sorted(tactics)})

    all_results = list(technique_results.values()) + [r for r in alert_results.values() if not r.get("unsupported")]
    return {
        "attack_version": PINNED_ATTACK_VERSION,
        "reference_sha256": load_reference()["source_sha256"],
        "techniques_checked": len(technique_results),
        "alert_mappings_checked": len(alert_results),
        "techniques_valid": sum(1 for r in technique_results.values() if r["valid"]),
        "alert_mappings_valid": sum(1 for r in alert_results.values() if r["valid"]),
        "errors": sum(len(r.get("errors", [])) for r in all_results),
        "warnings": sum(len(r.get("warnings", [])) for r in all_results),
        "conflicting_duplicates": duplicates,
        "technique_results": technique_results,
        "alert_results": alert_results,
    }
