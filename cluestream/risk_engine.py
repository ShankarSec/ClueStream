"""
CLUESTREAM Phase 5A — explainable risk assessment.

Risk answers: "How significant is the potential security consequence?"
It is intentionally separate from severity (observed seriousness), confidence
(evidence reliability) and priority (investigation urgency).

The model uses bounded, documented factors. Event volume never directly drives
risk: repeated evidence is collapsed by distinct evidence identity before any
count is used. No hidden multiplier or undisclosed adjustment is applied.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

from .core.constants import SEVERITY_RANK

# Documented weights: sum to 1.0. Rationale in docs/PHASE_5A_IMPLEMENTATION.md.
WEIGHTS: Dict[str, float] = {
    "severity": 0.30,
    "impact": 0.20,
    "attack_progression": 0.15,
    "asset_exposure": 0.15,
    "evidence_quality": 0.10,
    "confidence": 0.10,
}
# Thresholds kept identical to legacy classify_risk() to avoid divergent contracts.
BANDS: Tuple[Tuple[float, str], ...] = ((80.0, "CRITICAL"), (60.0, "HIGH"), (30.0, "MEDIUM"))
CONFIDENCE_LEVELS = {"VERY LOW": 0.0, "LOW": 0.25, "MODERATE": 0.5, "HIGH": 0.75, "VERY HIGH": 1.0}
HIGH_IMPACT_TYPES = {"ATTACK_CHAIN", "CLOUD_PERSISTENCE", "AD_PRIVILEGE_ESCALATION", "WEBSHELL",
                     "COMMAND_INJECTION", "LARGE_DATA_EXFIL", "EVENT_LOG_CLEARED", "DNS_TUNNELING"}


def _bounded(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def _evidence_identities(alerts: Iterable[Dict[str, Any]]) -> List[str]:
    ids = set()
    for alert in alerts:
        signature = alert.get("evidence_signature") or alert.get("evidence_canonical_key")
        if signature:
            ids.add(str(signature))
            continue
        for ref in alert.get("evidence") or []:
            if isinstance(ref, dict):
                ids.add(f"{ref.get('source_file')}:{ref.get('line_number')}:{ref.get('event_id')}")
            else:
                ids.add(str(ref))
    return sorted(ids)


def severity_factor(alerts: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    rows = list(alerts or [])
    ranks = [SEVERITY_RANK.get(str(a.get("severity", "")).upper(), 0) for a in rows]
    peak = max(ranks) if ranks else 0
    denominator = max(1, SEVERITY_RANK.get("CRITICAL", 5))
    value = _bounded(peak / denominator)
    return {"value": round(value, 4), "weight": WEIGHTS["severity"],
            "observation": f"highest observed severity rank {peak}/{denominator} across {len(rows)} alert(s)",
            "basis": "severity is taken from the strongest observed alert; quantity does not raise it"}


def impact_factor(alerts: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    rows = list(alerts or [])
    types = {str(a.get("alert_type") or "") for a in rows}
    tactics = {str((a.get("mitre_attack") or {}).get("tactic") or "") for a in rows}
    tactics.discard("")
    tactics.discard("Unknown")
    tactics.discard("Multiple")
    strong = sorted(t for t in types if t in HIGH_IMPACT_TYPES)
    signal = min(len(strong), 3) / 3.0 * 0.7 + min(len(tactics), 5) / 5.0 * 0.3
    return {"value": round(_bounded(signal), 4), "weight": WEIGHTS["impact"],
            "observation": f"{len(strong)} distinct high-impact alert type(s), {len(tactics)} distinct ATT&CK tactic(s)",
            "basis": "distinct impact signals only; duplicate detections are not counted again"}


def progression_factor(relationships: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    stages = (((relationships or {}).get("attack_sequence") or {}).get("observed_stages") or [])
    value = _bounded(len(set(stages)) / 5.0)
    return {"value": round(value, 4), "weight": WEIGHTS["attack_progression"],
            "observation": f"{len(set(stages))} alert-backed attack stage(s) observed",
            "basis": "only MITRE tactics attached to real alerts count; inferred gaps do not"}


def exposure_factor(context: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    identities = (context or {}).get("identities") or {}
    assets = set(identities.get("hosts") or []) | set(identities.get("users") or []) | set(identities.get("source_ips") or [])
    value = _bounded((len(assets).bit_length() - 1 if assets else 0) / 3.0)
    return {"value": round(value, 4), "weight": WEIGHTS["asset_exposure"],
            "observation": f"{len(assets)} distinct affected identity/host/source value(s)",
            "basis": "log2 of distinct assets, capped at 8; raw event volume excluded"}


def evidence_quality_factor(alerts: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    identities = _evidence_identities(alerts)
    value = _bounded(((len(identities).bit_length() - 1) if identities else 0) / 3.0)
    return {"value": round(value, 4), "weight": WEIGHTS["evidence_quality"],
            "observation": f"{len(identities)} distinct canonical evidence identity/identities",
            "basis": "log2 of unique evidence, capped at 8; copies of one event add nothing"}


def confidence_factor(confidence: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    level = str((confidence or {}).get("classification") or (confidence or {}).get("level") or "LOW").upper()
    value = CONFIDENCE_LEVELS.get(level, CONFIDENCE_LEVELS["LOW"])
    return {"value": round(value, 4), "weight": WEIGHTS["confidence"],
            "observation": f"confidence classification {level}",
            "basis": "confidence is computed independently; risk only acknowledges its reliability"}


def classify_score(score: float, alerts: Iterable[Dict[str, Any]]) -> str:
    if not list(alerts or []):
        return "INFORMATIONAL"
    for threshold, label in BANDS:
        if score >= threshold:
            return label
    return "LOW"


def assess_risk(alerts: Iterable[Dict[str, Any]], *, context: Optional[Dict[str, Any]] = None,
                relationships: Optional[Dict[str, Any]] = None,
                confidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    rows = list(alerts or [])
    factors = {
        "severity": severity_factor(rows),
        "impact": impact_factor(rows),
        "attack_progression": progression_factor(relationships),
        "asset_exposure": exposure_factor(context),
        "evidence_quality": evidence_quality_factor(rows),
        "confidence": confidence_factor(confidence),
    }
    contributions = {k: round(v["value"] * v["weight"], 4) for k, v in factors.items()}
    score = round(min(100.0, max(0.0, sum(contributions.values()) * 100.0)), 1)
    classification = classify_score(score, rows)
    negative = []
    missing = sorted(set((context or {}).get("missing_context") or []))
    contradictions = (relationships or {}).get("contradictions") or []
    if missing:
        negative.append(f"{len(missing)} missing-context note(s) recorded; not treated as positive evidence")
    if contradictions:
        negative.append(f"{len(contradictions)} contradiction(s) preserved; reliability limited")
    return {
        "score": score,
        "classification": classification,
        "factors": factors,
        "contributions": contributions,
        "methodology": "bounded weighted sum of six documented factors; see factors[].basis",
        "positive_factors": [k for k, v in contributions.items() if v > 0],
        "negative_factors": negative,
        "evidence_identities": _evidence_identities(rows),
        "missing_information": missing,
        "contradictions": contradictions,
        "limitations": ["synthetic factors are not real-world accuracy evidence",
                        "missing information lowers reliability, not observed severity"],
    }
