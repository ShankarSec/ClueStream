"""
CLUESTREAM Phase 5D — explainable risk intelligence.

Combines the independent confidence, risk and priority engines into one
structured assessment. Every conclusion names its supporting evidence and
documents uncertainty; unsupported claims are never generated.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, Optional

from .confidence_engine import assess_confidence
from .priority_engine import assess_priority
from .risk_engine import assess_risk


def assess_investigation(alerts: Iterable[Dict[str, Any]], *,
                         context: Optional[Dict[str, Any]] = None,
                         relationships: Optional[Dict[str, Any]] = None,
                         evidence_manifest: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    rows = list(alerts or [])
    confidence = assess_confidence(rows, context=context, relationships=relationships,
                                   evidence_manifest=evidence_manifest)
    risk = assess_risk(rows, context=context, relationships=relationships, confidence=confidence)
    priority = assess_priority(risk, confidence, alerts=rows, context=context,
                               relationships=relationships)
    refs = sorted({str(r.get("event_id") or "") for r in (context or {}).get("evidence") or [] if r.get("event_id")})
    summary = (
        f"Risk is {risk['classification']} ({risk['score']}/100). "
        f"Confidence is {confidence['classification']}. "
        f"Priority is {priority['classification']}. "
        f"{confidence['explanation']}"
    )
    return {
        "risk": risk,
        "confidence": confidence,
        "priority": priority,
        "explanation": {
            "risk_classification": risk["classification"],
            "risk_score": risk["score"],
            "confidence_classification": confidence["classification"],
            "priority_classification": priority["classification"],
            "positive_factors": sorted(set(risk["positive_factors"] + confidence["positive_factors"])),
            "negative_factors": sorted(set(risk["negative_factors"] + confidence["negative_factors"])),
            "supporting_evidence_refs": refs,
            "contradictions": risk["contradictions"],
            "missing_information": sorted(set(risk["missing_information"] + confidence["missing_information"])),
            "methodology": (
                "confidence, risk and priority are independent bounded models; "
                "duplicate evidence is collapsed before corroboration; "
                + risk["methodology"]
            ),
            "assessment_limitations": risk["limitations"] + priority["limitations"],
            "summary": summary,
        },
    }
