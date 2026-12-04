"""CLUESTREAM triage engine.

Ranks correlated incidents so an analyst knows what to open first. Every score is explainable: the result lists each
factor, its weight and the points it contributed.

Bands: Critical (>= 80), High (>= 60), Medium (>= 40), Low (>= 20), Informational (< 20).
Host / user criticality come from ``triage.critical_hosts`` / ``triage.critical_users`` (fnmatch patterns) in config.yaml, with
conservative name heuristics as a fallback.
"""
from __future__ import annotations

import ipaddress
import math
from fnmatch import fnmatchcase
from typing import Any, Dict, Iterable, List, Optional

from .core.constants import SEVERITY_RANK

BANDS = (("Critical", 80.0), ("High", 60.0), ("Medium", 40.0), ("Low", 20.0), ("Informational", 0.0))

WEIGHTS: Dict[str, float] = {
    "severity": 30.0, "confidence": 15.0, "ioc_quality": 10.0, "correlation": 10.0,
    "host_criticality": 10.0, "user_criticality": 10.0, "mitre": 10.0, "frequency": 5.0,
}

_SEVERITY_FACTOR = {"CRITICAL": 1.0, "HIGH": 0.75, "MEDIUM": 0.5, "LOW": 0.25}
_TACTIC_FACTOR = {
    "Impact": 1.0, "Exfiltration": 1.0, "Credential Access": 0.9, "Lateral Movement": 0.9, "Privilege Escalation": 0.85,
    "Command and Control": 0.85, "Persistence": 0.8, "Defense Evasion": 0.75, "Execution": 0.7, "Initial Access": 0.65,
    "Collection": 0.6, "Discovery": 0.35, "Reconnaissance": 0.3,
}
_HOST_HINTS = ("dc", "domain", "ad-", "sql", "db", "prod", "vault", "backup", "fileserv", "exchange", "pki", "ca-")
_USER_HINTS = ("admin", "root", "administrator", "svc", "service", "sa", "krbtgt", "ceo", "cfo")

DEFAULT_TRIAGE: Dict[str, Any] = {"critical_hosts": [], "critical_users": []}


def band_for(score: float) -> str:
    for name, floor in BANDS:
        if score >= floor:
            return name
    return "Informational"


def _matches(value: str, patterns: Iterable[str]) -> bool:
    v = value.lower()
    return any(fnmatchcase(v, str(p).lower()) for p in patterns)


def _criticality(values: Iterable[str], patterns: List[str], hints: tuple) -> float:
    best = 0.0
    for v in values:
        if patterns and _matches(v, patterns):
            return 1.0
        low = v.lower()
        # CLUESTREAM fix (AUD-DET-12): short hints such as "sa" must not match as
        # suffixes (e.g. "lisa"); require a real token for prefix/suffix matching.
        if any(low == h or (len(h) >= 3 and (low.startswith(h) or low.endswith(h))) or (len(h) > 3 and h in low)
               for h in hints):
            best = max(best, 0.7)
    return best


def _is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified)


def _ioc_quality(incident: Dict[str, Any], iocs: Optional[Dict[str, Any]]) -> float:
    """Share of the incident's addresses that are routable (actionable) plus a bonus for hashes / URLs in the IOC set."""
    ips = incident.get("source_ips") or []
    score = (sum(1 for i in ips if _is_public(i)) / len(ips)) if ips else 0.0
    if iocs:
        if iocs.get("sha256_hashes") or iocs.get("md5_hashes") or iocs.get("sha1_hashes"):
            score += 0.25
        if iocs.get("domains") or iocs.get("urls"):
            score += 0.15
    return min(score, 1.0)


def _frequency(count: int) -> float:
    return min(1.0, math.log2(max(count, 1)) / 5.0)  # 1 alert -> 0, 32+ alerts -> 1


def triage_incident(incident: Dict[str, Any], alerts_by_id: Dict[str, Dict[str, Any]],
                    iocs: Optional[Dict[str, Any]] = None, cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = {**DEFAULT_TRIAGE, **(cfg or {})}
    sev = _SEVERITY_FACTOR.get(str(incident.get("severity", "")).upper(), 0.25)
    conf = max(0.0, min(float(incident.get("confidence") or 0), 100.0)) / 100.0
    techs = incident.get("mitre_techniques") or []
    tactics = {t.get("tactic") for t in techs if t.get("tactic")}
    mitre = max((_TACTIC_FACTOR.get(t, 0.3) for t in tactics), default=0.0)
    stages = len({t for t in tactics if t in _TACTIC_FACTOR})
    n_alerts = int(incident.get("alert_count") or len(incident.get("alerts") or []))
    # CLUESTREAM fix (AUD-DET-04): both corroboration terms must be non-negative;
    # 0 MITRE tactics previously yielded -0.25 and subtracted points from the score.
    corr = min(1.0, 0.25 * min(max(0, n_alerts - 1), 2) + 0.25 * min(max(0, stages - 1), 2)) if n_alerts > 0 else 0.0
    if incident.get("campaign"):
        corr = min(1.0, corr + 0.25)
    factors = {
        "severity": sev, "confidence": conf, "ioc_quality": _ioc_quality(incident, iocs), "correlation": corr,
        "host_criticality": _criticality(incident.get("affected_hosts") or [], cfg["critical_hosts"], _HOST_HINTS),
        "user_criticality": _criticality(incident.get("affected_users") or [], cfg["critical_users"], _USER_HINTS),
        "mitre": mitre, "frequency": _frequency(n_alerts),
    }
    breakdown = {k: {"weight": WEIGHTS[k], "factor": round(v, 3), "points": round(WEIGHTS[k] * v, 2)} for k, v in factors.items()}
    score = round(sum(b["points"] for b in breakdown.values()), 1)
    # A high-confidence CRITICAL alert must never be buried by thin corroboration.
    if sev == 1.0 and conf >= 0.8:
        score = max(score, 60.0)
    band = band_for(score)
    host_crit = factors["host_criticality"]
    user_crit = factors["user_criticality"]
    max_crit = max(host_crit, user_crit)
    if max_crit >= 0.9 or str(incident.get("attack_stage") or "") in ("Impact", "Exfiltration", "Privilege Escalation"):
        biz_impact = "High"
        impact_reason = "Critical host/account pattern or high-impact attack stage involved."
    elif max_crit >= 0.5 or n_alerts >= 3:
        biz_impact = "Medium"
        impact_reason = "Elevated asset/account sensitivity or multi-alert scope."
    else:
        biz_impact = "Low"
        impact_reason = "No critical asset/account markers configured or inferred."

    conf_pct = round(conf * 100.0, 1)
    if conf_pct >= 75.0:
        conf_level = "HIGH"
        conf_reason = f"Strong evidence support ({conf_pct:.0f}% detector confidence across {n_alerts} alert(s))."
    elif conf_pct >= 45.0:
        conf_level = "MEDIUM"
        conf_reason = f"Moderate evidence support ({conf_pct:.0f}% detector confidence); additional corroboration helpful."
    else:
        conf_level = "LOW"
        conf_reason = f"Limited evidence support ({conf_pct:.0f}% detector confidence); treat as an investigative lead."

    pri_code = str(incident.get("priority") or "P4")
    if sev == 1.0 or (sev >= 0.75 and biz_impact == "High"):
        pri_label = "Immediate (P1)"
        pri_reason = "Critical technical severity or high-severity activity on high-impact assets."
    elif sev >= 0.75 or (sev >= 0.5 and biz_impact in ("High", "Medium")):
        pri_label = "High (P2)"
        pri_reason = "High technical severity or medium severity with elevated business impact."
    elif sev >= 0.5 or biz_impact == "Medium":
        pri_label = "Medium (P3)"
        pri_reason = "Moderate severity/impact; investigate in normal analyst queue."
    else:
        pri_label = "Low (P4)"
        pri_reason = "Low technical severity and low inferred business impact."

    return {
        "incident_id": incident.get("incident_id"),
        "name": incident.get("title"),
        "band": band,
        "risk_score": score,
        "severity": incident.get("severity"),
        "confidence": incident.get("confidence"),
        "confidence_level": conf_level,
        "confidence_reason": conf_reason,
        "business_impact": biz_impact,
        "impact_reason": impact_reason,
        "priority": pri_code,
        "priority_label": pri_label,
        "priority_reason": pri_reason,
        "users": list(incident.get("affected_users") or []),
        "hosts": list(incident.get("affected_hosts") or []),
        "source_ips": list(incident.get("source_ips") or []),
        "mitre": [t.get("id") for t in techs if t.get("id")],
        "alert_count": n_alerts,
        "status": incident.get("status", "Open"),
        "breakdown": breakdown,
        "reasons": [f"{k.replace('_', ' ')}: {v['points']:.1f}/{v['weight']:.0f}" for k, v in
                    sorted(breakdown.items(), key=lambda kv: -kv[1]["points"]) if v["points"] > 0][:4],
    }


def triage_incidents(incidents: List[Dict[str, Any]], alerts: List[Dict[str, Any]],
                     iocs: Optional[Dict[str, Any]] = None, cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Return ``{"items": [...ranked...], "counts": {band: n}}``."""
    by_id: Dict[str, Dict[str, Any]] = {str(a.get("alert_id")): a for a in alerts}
    items = [triage_incident(i, by_id, iocs, cfg) for i in incidents]
    items.sort(key=lambda t: (-t["risk_score"], -SEVERITY_RANK.get(str(t.get("severity")).upper(), 0), str(t["incident_id"])))
    counts = {name: 0 for name, _ in BANDS}
    for t in items:
        counts[t["band"]] += 1
    return {"items": items, "counts": counts}
