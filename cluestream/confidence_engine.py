"""
CLUESTREAM Phase 5B — independent evidence confidence assessment.

Confidence answers: "How reliable is the evidence supporting this finding?"
It is computed independently of risk and severity. Duplicate copies of one
event never count as independent corroboration.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, Optional, Set, Tuple

# Ordinal criteria, documented in docs/PHASE_5B_IMPLEMENTATION.md.
MAX_CHECK = 2
BANDS: Tuple[Tuple[int, str], ...] = ((11, "VERY HIGH"), (8, "HIGH"), (5, "MODERATE"), (2, "LOW"))
DEFAULT_BAND = "VERY LOW"
STATUSES = ("observed", "correlated", "inferred", "analyst interpretation", "unknown")


def _identities(alerts: Iterable[Dict[str, Any]]) -> Set[str]:
    found = set()
    for alert in alerts:
        sig = alert.get("evidence_signature") or alert.get("evidence_canonical_key")
        if sig:
            found.add(str(sig))
            continue
        for ref in alert.get("evidence") or []:
            if isinstance(ref, dict):
                found.add(f"{ref.get('source_file')}:{ref.get('line_number')}:{ref.get('event_id')}")
            else:
                found.add(str(ref))
    return found


def _parse(value: Any):
    if not value:
        return None
    from datetime import datetime
    try:
        text = str(value)
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=datetime.now().astimezone().tzinfo)
    except (ValueError, TypeError):
        return None


def assess_confidence(alerts: Iterable[Dict[str, Any]], *,
                      context: Optional[Dict[str, Any]] = None,
                      relationships: Optional[Dict[str, Any]] = None,
                      evidence_manifest: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    rows = list(alerts or [])
    checks: Dict[str, Dict[str, Any]] = {}

    # 1. Evidence completeness
    with_evidence = sum(1 for a in rows if a.get("evidence") or a.get("evidence_signature"))
    ratio = with_evidence / len(rows) if rows else 0.0
    checks["completeness"] = {
        "points": 2 if ratio >= 0.9 else 1 if ratio >= 0.5 else 0,
        "status": "observed",
        "detail": f"{with_evidence}/{len(rows)} alert(s) carry evidence references",
    }

    # 2. Independent corroboration (distinct evidence identities, not copies)
    unique = _identities(rows)
    checks["corroboration"] = {
        "points": 2 if len(unique) >= 3 else 1 if len(unique) == 2 else 0,
        "status": "correlated" if len(unique) >= 2 else "unknown",
        "detail": f"{len(unique)} distinct canonical evidence identity/identities",
    }

    # 3. Identity certainty
    identities = (context or {}).get("identities") or {}
    dims = sum(1 for key in ("users", "hosts", "source_ips") if identities.get(key))
    checks["identity_certainty"] = {
        "points": 2 if dims >= 2 else 1 if dims == 1 else 0,
        "status": "observed" if dims else "unknown",
        "detail": f"{dims} identity dimension(s) available (users/hosts/source IPs)",
    }

    # 4. Temporal consistency
    stamps = [_parse(a.get("timestamp") or a.get("first_seen")) for a in rows]
    valid = [s for s in stamps if s is not None]
    checks["temporal_consistency"] = {
        "points": 2 if rows and len(valid) == len(rows) else 1 if valid else 0,
        "status": "observed" if valid else "unknown",
        "detail": f"{len(valid)}/{len(rows)} timestamp(s) usable",
    }

    # 5. Relationship validity
    rels = (relationships or {}).get("relationships") or []
    evidenced = [r for r in rels if r.get("evidence") and r.get("rationale")]
    checks["relationship_validity"] = {
        "points": 2 if len(evidenced) >= 2 else 1 if evidenced else 0,
        "status": "inferred" if evidenced else "unknown",
        "detail": f"{len(evidenced)} evidence-backed relationship(s)",
    }

    # 6. Contradictions (negative evidence, always preserved)
    contradictions = (relationships or {}).get("contradictions") or []
    checks["contradictions"] = {
        "points": -1 if contradictions else 0,
        "status": "observed" if contradictions else "unknown",
        "detail": f"{len(contradictions)} contradiction(s) preserved",
    }

    # 7. Evidence provenance
    manifest = (evidence_manifest or {}).get("files") or []
    hashed = sum(1 for f in manifest if f.get("sha256"))
    checks["provenance"] = {
        "points": 2 if hashed >= 2 else 1 if hashed == 1 else 0,
        "status": "observed" if hashed else "unknown",
        "detail": f"{hashed} original file(s) with SHA-256 provenance",
    }

    total = sum(max(0, min(MAX_CHECK, c["points"])) for k, c in checks.items() if k != "contradictions")
    total += max(-1, min(0, checks["contradictions"]["points"]))
    classification = next((label for threshold, label in BANDS if total >= threshold), DEFAULT_BAND)

    positive = [k for k, c in checks.items() if c["points"] > 0]
    negative = [c["detail"] for c in checks.values() if c["points"] < 0]
    missing = [c["detail"] for c in checks.values() if c["status"] == "unknown"]
    explanation = (
        f"Confidence is {classification.lower()} because {checks['corroboration']['detail']} and "
        f"{checks['completeness']['detail']}; {checks['temporal_consistency']['detail']}. "
        f"{checks['relationship_validity']['detail']}."
    )
    if negative:
        explanation += " " + "; ".join(negative) + " reduce reliability."
    return {
        "classification": classification,
        "score": total,
        "checks": checks,
        "positive_factors": positive,
        "negative_factors": negative,
        "missing_information": missing,
        "explanation": explanation,
        "status_vocabulary": list(STATUSES),
        "methodology": "seven bounded ordinal checks; duplicates collapsed before corroboration",
    }
