"""
CLUESTREAM — Explainable Risk Scoring Engine
Every score component is documented with evidence.
No black-box scoring.

IP classification for IOC scoring uses is_external_ip() from .ioc,
which correctly treats RFC 5737 documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24) as EXTERNAL (anomalous in production
logs). This differs from Python's ipaddress.is_global which returns
False for these ranges.
"""
from __future__ import annotations

import re
import textwrap
from typing import Any, Dict, List, Optional, Tuple

from .ioc import is_external_ip


# ─── Budget allocation ────────────────────────────────────────────────────────

BUDGETS = {
    "severity":          40,
    "attack_chain":      20,
    "asset_criticality": 15,
    "ioc_confidence":    15,
    "business_impact":   10,
}

CRITICAL_ASSET_KEYWORDS = {
    "hostname": [
        "dc", "domain", "ad", "ldap", "kerberos",
        "prod", "prd", "db", "database", "sql", "oracle",
        "backup", "bkp", "erp", "sap", "hr", "payroll",
        "fin", "finance", "pay",
    ],
}

IMPACT_ALERT_WEIGHTS = {
    "ATTACK_CHAIN":               3,
    "CLOUD_PERSISTENCE":          3,
    "AD_PRIVILEGE_ESCALATION":    3,
    "WEBSHELL":                   3,
    "COMMAND_INJECTION":          2,
    "LARGE_DATA_EXFIL":           2,
    "EVENT_LOG_CLEARED":          2,
    "DNS_TUNNELING":              2,
    "AUTH_BRUTE_FORCE":           2,
    "AUTH_FAILURES_THEN_SUCCESS": 2,
    "KERBEROASTING":              1,
    "ASREP_ROASTING":             1,
}


# ─── Severity ─────────────────────────────────────────────────────────────────

def _severity_contribution(alerts: List[Dict]) -> Tuple[float, List[str]]:
    """Score based on severity distribution of all alerts."""
    if not alerts:
        return 0.0, ["No alerts detected"]

    weights = {"CRITICAL": 1.0, "HIGH": 0.6, "MEDIUM": 0.3, "LOW": 0.1}
    weighted_sum = sum(
        weights.get(str(a.get("severity", "LOW")).upper(), 0.1)
        for a in alerts
    )
    # Normalize: 10 high-severity alerts → full budget
    raw = min(weighted_sum / 10, 1.0)
    critical_count = sum(1 for a in alerts if str(a.get("severity", "")).upper() == "CRITICAL")
    high_count     = sum(1 for a in alerts if str(a.get("severity", "")).upper() == "HIGH")

    detail = (
        f"{len(alerts)} total alerts — "
        f"{critical_count} CRITICAL, {high_count} HIGH; "
        f"weighted severity score: {weighted_sum:.1f}"
    )
    return round(raw * BUDGETS["severity"], 1), [detail]


# ─── Attack Chain ─────────────────────────────────────────────────────────────

def _chain_contribution(
    alerts: List[Dict],
    attack_chains: Optional[List[Dict]] = None,
) -> Tuple[float, List[str]]:
    """
    Score based on attack chain coverage.
    Uses observed_stages from chain data when available (more accurate),
    falls back to distinct tactic count.
    """
    attack_chains = [c for c in (attack_chains or []) if c]

    # Primary: use observed stages from reconstructed chains
    if attack_chains:
        max_observed = max(
            (c.get("observed_stages", 0) for c in attack_chains),
            default=0,
        )
        max_confidence = max(
            (float(c.get("confidence", 0)) for c in attack_chains),
            default=0.0,
        )
        # 5+ observed stages → full stage factor
        stage_factor = min(max_observed / 5, 1.0)
        conf_factor = max_confidence / 100.0
        raw = stage_factor * 0.6 + conf_factor * 0.4
        detail = (
            f"{max_observed} kill-chain stages observed across "
            f"{len(attack_chains)} chain(s); "
            f"max confidence {max_confidence:.0f}%"
        )
        return round(raw * BUDGETS["attack_chain"], 1), [detail]

    # Fallback: count distinct MITRE tactics from alerts
    stages_seen = set()
    for a in alerts:
        tactic = (a.get("mitre_attack") or {}).get("tactic")
        if tactic and tactic not in ("Unknown", "Multiple"):
            stages_seen.add(tactic)

    chain_alerts = [a for a in alerts if a.get("alert_type") == "ATTACK_CHAIN"]
    conf_factor = max(
        (float(a.get("confidence", 0)) / 100 for a in chain_alerts),
        default=0.0,
    )

    stage_factor = min(len(stages_seen) / 5, 1.0)
    raw = stage_factor * 0.6 + conf_factor * 0.4

    detail = (
        f"{len(stages_seen)} distinct ATT&CK tactics observed"
        + (f"; {len(chain_alerts)} chain alert(s)" if chain_alerts else "")
    )
    return round(raw * BUDGETS["attack_chain"], 1), [detail]


# ─── Asset Criticality ────────────────────────────────────────────────────────

def _asset_contribution(
    alerts: List[Dict],
    asset_inventory: Optional[Dict] = None,
) -> Tuple[float, List[str]]:
    """Score based on assets touched; known critical assets score higher."""
    asset_inventory = asset_inventory or {}
    touched = set()
    for a in alerts:
        for key in ("source_ip", "dest_ip", "hostname"):
            val = a.get(key)
            if val and str(val) not in ("None", "", "Unknown"):
                touched.add(str(val).lower())

    if not touched:
        return 0.0, ["No identifiable assets in alerts"]

    critical_hits = 0
    for host in touched:
        entry = asset_inventory.get(host, {})
        if entry.get("criticality") == "high":
            critical_hits += 1
            continue
        # CLUESTREAM fix (AUD-DET-08): match critical-asset hints on token boundaries.
        # Unanchored short tokens ("ad", "db", "hr", "pay") flagged ordinary hosts such
        # as upload01, download-srv and payload-cache as critical.
        if any(re.search(r"(?:^|[-_.])" + re.escape(tok) + r"(?=$|[-_.]|\d)", host.lower())
               for tok in CRITICAL_ASSET_KEYWORDS["hostname"]):
            critical_hits += 1

    ratio = critical_hits / len(touched) if touched else 0
    raw = min(critical_hits, 3) / 3 * 0.7 + ratio * 0.3
    detail = (
        f"{len(touched)} unique assets touched, "
        f"{critical_hits} rated/inferred as critical"
    )
    return round(raw * BUDGETS["asset_criticality"], 1), [detail]


# ─── IOC Intelligence ─────────────────────────────────────────────────────────

def _ioc_contribution(iocs: Dict) -> Tuple[float, List[str]]:
    """
    Score based on IOC quality — external IPs and hashes score highest.

    Uses is_external_ip() from .ioc which correctly classifies
    RFC 5737 documentation ranges as external (anomalous in prod).
    Prefers pre-computed external_ip_count from the new IOC extractor.
    """
    if not iocs:
        return 0.0, ["No IOC data provided"]

    # Use pre-computed count if available (from updated ioc.py)
    if "external_ip_count" in iocs:
        external_count = iocs["external_ip_count"]
        external_ips = iocs.get("external_ips", [])
    else:
        # Fallback: classify manually using is_external_ip
        external_ips = [
            v for v in iocs.get("ip_addresses", [])
            if is_external_ip(str(v))
        ]
        external_count = len(external_ips)

    hashes = sorted(
        set(iocs.get("md5_hashes", []))
        | set(iocs.get("sha1_hashes", []))
        | set(iocs.get("sha256_hashes", []))
    )
    urls_domains = iocs.get("urls", []) + iocs.get("domains", [])
    high_conf = iocs.get("high_confidence", [])

    signal  = min(external_count, 5) * 1.0
    signal += min(len(hashes), 5) * 1.5
    signal += min(len(urls_domains), 5) * 0.8
    signal += min(len(high_conf), 3) * 0.5

    raw = min(signal / 15, 1.0)
    detail = (
        f"{external_count} external IPs, "
        f"{len(hashes)} hashes, "
        f"{len(urls_domains)} domains/URLs, "
        f"{len(high_conf)} high-confidence IOCs"
    )
    return round(raw * BUDGETS["ioc_confidence"], 1), [detail]


# ─── Business Impact ──────────────────────────────────────────────────────────

def _impact_contribution(alerts: List[Dict]) -> Tuple[float, List[str]]:
    """Score based on business-impact alert types."""
    total = sum(IMPACT_ALERT_WEIGHTS.get(a.get("alert_type", ""), 0) for a in alerts)
    raw = min(total / 9, 1.0)
    detail = f"Business impact signals: {total} (max budget = 9)"
    return round(raw * BUDGETS["business_impact"], 1), [detail]


# ─── Classification ───────────────────────────────────────────────────────────

def classify_risk(score: float) -> str:
    if score >= 80: return "CRITICAL"
    if score >= 60: return "HIGH"
    if score >= 30: return "MEDIUM"
    return "LOW"


# ─── Main Entry Point ─────────────────────────────────────────────────────────

def calculate_risk_score(
    alerts: List[Dict],
    iocs: Optional[Dict] = None,
    asset_inventory: Optional[Dict] = None,
    attack_chains: Optional[List[Dict]] = None,
) -> Dict[str, Any]:
    """
    Compute explainable 0-100 risk score.

    Args:
        alerts:          List of alert dicts.
        iocs:            IOC dict from extract_iocs().
        asset_inventory: Optional asset criticality mapping.
        attack_chains:   Optional list of chain dicts from reconstruct_attack_chains().

    Returns:
        risk_score:     float 0-100
        max_score:      100
        classification: CRITICAL/HIGH/MEDIUM/LOW
        breakdown:      per-factor explanation
    """
    alerts = alerts or []
    iocs   = iocs or {}

    sev_pts,    sev_detail    = _severity_contribution(alerts)
    chain_pts,  chain_detail  = _chain_contribution(alerts, attack_chains)
    asset_pts,  asset_detail  = _asset_contribution(alerts, asset_inventory)
    ioc_pts,    ioc_detail    = _ioc_contribution(iocs)
    impact_pts, impact_detail = _impact_contribution(alerts)

    total = round(
        sev_pts + chain_pts + asset_pts + ioc_pts + impact_pts, 1
    )
    total = max(0.0, min(total, 100.0))

    breakdown = {
        "Severity Distribution": {
            "points":   sev_pts,
            "max":      BUDGETS["severity"],
            "evidence": "; ".join(sev_detail),
        },
        "Attack Chain Coverage": {
            "points":   chain_pts,
            "max":      BUDGETS["attack_chain"],
            "evidence": "; ".join(chain_detail),
        },
        "Asset Criticality": {
            "points":   asset_pts,
            "max":      BUDGETS["asset_criticality"],
            "evidence": "; ".join(asset_detail),
        },
        "IOC Intelligence": {
            "points":   ioc_pts,
            "max":      BUDGETS["ioc_confidence"],
            "evidence": "; ".join(ioc_detail),
        },
        "Business Impact": {
            "points":   impact_pts,
            "max":      BUDGETS["business_impact"],
            "evidence": "; ".join(impact_detail),
        },
    }

    explanation = (
        f"Risk score of {total}/100 ({classify_risk(total)}) is based on: "
        f"alert severity ({sev_pts}/{BUDGETS['severity']}), "
        f"attack chain ({chain_pts}/{BUDGETS['attack_chain']}), "
        f"asset criticality ({asset_pts}/{BUDGETS['asset_criticality']}), "
        f"IOC confidence ({ioc_pts}/{BUDGETS['ioc_confidence']}), "
        f"business impact ({impact_pts}/{BUDGETS['business_impact']})."
    )
    saturated = [name for name, item in breakdown.items()
                 if item["points"] >= item["max"]]
    if saturated:
        explanation += (
            " Calibration note: " + ", ".join(saturated)
            + " reached its budget cap; the aggregate score saturates and should "
              "not be used to compare workloads of different size. "
              "See docs/PHASE_5A_IMPLEMENTATION.md."
        )

    return {
        "risk_score":     total,
        "max_score":      100,
        "classification": classify_risk(total),
        "breakdown":      breakdown,
        "explanation":    explanation,
    }


# ─── Report Formatting ────────────────────────────────────────────────────────

def format_breakdown(result: Dict) -> str:
    """Human-readable breakdown for text reports."""
    lines = ["", "── Risk Score Breakdown ──────────────────────────────", ""]
    for label, data in result["breakdown"].items():
        lines.append(f"  {label:<30} {data['points']:>5.1f} / {data['max']}")
        lines.append(f"    ↳ {data['evidence']}")
    lines.append("")
    lines.append(f"  {'Final Risk Score':<30} {result['risk_score']:>5.1f} / 100")
    lines.append(f"  {'Classification':<30} {result['classification']}")
    lines.append("")
    if result.get("explanation"):
        lines.extend(textwrap.wrap(
            f"  Explanation: {result['explanation']}",
            width=100,
            subsequent_indent=" " * 15,
            break_on_hyphens=False,
        ))
    return "\n".join(lines)   
