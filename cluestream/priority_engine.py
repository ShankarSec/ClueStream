"""
CLUESTREAM Phase 5C — transparent investigation priority.

Priority answers: "How urgently should an analyst investigate this finding?"
It is separate from risk (potential consequence), confidence (evidence
reliability) and severity (observed seriousness).
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, Optional

RISK_ORDINAL = {"INFORMATIONAL": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
CONFIDENCE_ORDINAL = {"VERY LOW": 0, "LOW": 1, "MODERATE": 2, "HIGH": 3, "VERY HIGH": 4}
PRIORITY_LABELS = {0: "Informational", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
HIGH_IMPACT_TYPES = {"ATTACK_CHAIN", "CLOUD_PERSISTENCE", "AD_PRIVILEGE_ESCALATION", "WEBSHELL",
                     "COMMAND_INJECTION", "LARGE_DATA_EXFIL", "EVENT_LOG_CLEARED", "DNS_TUNNELING"}


def assess_priority(risk: Dict[str, Any], confidence: Dict[str, Any], *,
                    alerts: Optional[Iterable[Dict[str, Any]]] = None,
                    context: Optional[Dict[str, Any]] = None,
                    relationships: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    rows = list(alerts or [])
    risk_class = str(risk.get("classification") or "LOW").upper()
    base = RISK_ORDINAL.get(risk_class, 1)
    contributors = [f"risk classification {risk_class} provides base priority {base}"]

    impact_types = sorted({str(a.get("alert_type") or "") for a in rows} & HIGH_IMPACT_TYPES)
    stages = ((relationships or {}).get("attack_sequence") or {}).get("observed_stages") or []
    impact_boost = 1 if impact_types or len(set(stages)) >= 3 else 0
    if impact_boost:
        contributors.append("high-impact alert type(s) or 3+ observed attack stages raise urgency")

    identities = (context or {}).get("identities") or {}
    assets = set(identities.get("hosts") or []) | set(identities.get("users") or []) | set(identities.get("source_ips") or [])
    scope_boost = 1 if len(assets) >= 3 else 0
    if scope_boost:
        contributors.append("three or more affected identities/hosts/sources broaden investigation scope")

    ordinal = min(4, base + impact_boost + scope_boost)
    conf_class = str(confidence.get("classification") or "LOW").upper()
    caveats = []
    if CONFIDENCE_ORDINAL.get(conf_class, 1) <= 1:
        caveats.append(f"confidence is {conf_class}; priority reflects potential impact, not a confirmed incident")
    if (relationships or {}).get("contradictions"):
        caveats.append("contradictory evidence is preserved and requires analyst review")
    if (context or {}).get("missing_context"):
        caveats.append("missing context limits certainty")

    explanation = (
        f"Priority {PRIORITY_LABELS[ordinal]} because " + "; ".join(contributors) + "."
    )
    if caveats:
        explanation += " " + " ".join(caveats) + "."
    return {
        "classification": PRIORITY_LABELS[ordinal],
        "ordinal": ordinal,
        "contributors": contributors,
        "caveats": caveats,
        "confidence_reference": conf_class,
        "risk_reference": risk_class,
        "time_sensitivity": {
            "status": "unknown",
            "rationale": "recency alone is not used to raise priority; use explicit sequence evidence",
        },
        "explanation": explanation,
        "limitations": ["not a statement of maliciousness", "no automatic VPN/source-switching attribution"],
    }
