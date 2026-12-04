"""
CLUESTREAM — Enhanced MITRE ATT&CK Intelligence
Complete technique catalog with tactic mapping, rationale, and Navigator export.
"""
from __future__ import annotations
from typing import Any, Dict, List

from .core.constants import MITRE_TACTICS, VERSION

# Sentinel pseudo-ids are not ATT&CK techniques and must never be exported as
# technique IDs in an ATT&CK Navigator layer.
_SENTINEL_IDS = {"Unknown", "Multiple", "N/A", ""}
# Provenance for every mapping emitted below: it is inferred from the alert
# type, not confirmed by evidence.
_MAPPING_BASIS = "inferred_from_alert_type"


# ─── Full technique registry ──────────────────────────────────────────────────

TECHNIQUE_REGISTRY: Dict[str, Dict[str, Any]] = {
    # Reconnaissance
    "T1592": {"name": "Gather Victim Host Information",         "tactic": "Reconnaissance", "sub": None},
    "T1595": {"name": "Active Scanning",                        "tactic": "Reconnaissance", "sub": None},
    "T1595.001": {"name": "Active Scanning: Scanning IP Blocks", "tactic": "Reconnaissance", "sub": "T1595"},
    "T1046":  {"name": "Network Service Discovery",              "tactic": "Discovery",       "sub": None},

    # Initial Access
    "T1190": {"name": "Exploit Public-Facing Application",      "tactic": "Initial Access",  "sub": None},
    "T1078": {"name": "Valid Accounts",                         "tactic": "Initial Access",  "sub": None},
    "T1133": {"name": "External Remote Services",               "tactic": "Initial Access",  "sub": None},
    "T1110": {"name": "Brute Force",                            "tactic": "Credential Access","sub": None},
    "T1110.001": {"name": "Brute Force: Password Guessing",     "tactic": "Credential Access","sub": "T1110"},
    "T1110.003": {"name": "Brute Force: Password Spraying",     "tactic": "Credential Access","sub": "T1110"},
    "T1110.004": {"name": "Brute Force: Credential Stuffing",   "tactic": "Credential Access","sub": "T1110"},

    # Execution
    "T1059":  {"name": "Command and Scripting Interpreter",     "tactic": "Execution",       "sub": None},
    "T1059.001": {"name": "PowerShell",                         "tactic": "Execution",       "sub": "T1059"},
    "T1059.003": {"name": "Windows Command Shell",              "tactic": "Execution",       "sub": "T1059"},
    "T1218": {"name": "System Binary Proxy Execution",          "tactic": "Defense Evasion", "sub": None},
    "T1218.011": {"name": "Rundll32",                           "tactic": "Defense Evasion", "sub": "T1218"},

    # Persistence
    "T1136": {"name": "Create Account",                         "tactic": "Persistence",     "sub": None},
    "T1136.001": {"name": "Create Account: Local Account",      "tactic": "Persistence",     "sub": "T1136"},
    "T1505":    {"name": "Server Software Component",            "tactic": "Persistence",     "sub": None},
    "T1505.003": {"name": "Server Software Component: Web Shell","tactic": "Persistence",    "sub": "T1505"},
    "T1053": {"name": "Scheduled Task/Job",                     "tactic": "Persistence",     "sub": None},
    "T1053.005": {"name": "Scheduled Task",                     "tactic": "Persistence",     "sub": "T1053"},

    # Privilege Escalation
    "T1078.002": {"name": "Valid Accounts: Domain Accounts",    "tactic": "Privilege Escalation","sub": "T1078"},
    "T1098": {"name": "Account Manipulation",                   "tactic": "Persistence",     "sub": None},

    # Defense Evasion
    "T1070":    {"name": "Indicator Removal",                    "tactic": "Defense Evasion", "sub": None},
    "T1070.001": {"name": "Indicator Removal: Clear Windows Event Logs","tactic": "Defense Evasion","sub": "T1070"},

    # Credential Access
    "T1558":    {"name": "Steal or Forge Kerberos Tickets",      "tactic": "Credential Access","sub": None},
    "T1558.003": {"name": "Steal or Forge Kerberos Tickets: Kerberoasting","tactic": "Credential Access","sub": "T1558"},
    "T1558.004": {"name": "Steal or Forge Kerberos Tickets: AS-REP Roasting","tactic": "Credential Access","sub": "T1558"},
    "T1134":    {"name": "Access Token Manipulation",           "tactic": "Privilege Escalation","sub": None},
    "T1134.001": {"name": "Access Token Manipulation: Token Impersonation/Theft","tactic": "Privilege Escalation","sub": "T1134"},

    # Discovery
    "T1082": {"name": "System Information Discovery",           "tactic": "Discovery",       "sub": None},
    "T1083": {"name": "File and Directory Discovery",           "tactic": "Discovery",       "sub": None},
    "T1087": {"name": "Account Discovery",                      "tactic": "Discovery",       "sub": None},
    "T1069": {"name": "Permission Groups Discovery",            "tactic": "Discovery",       "sub": None},
    "T1018": {"name": "Remote System Discovery",                "tactic": "Discovery",       "sub": None},

    # Lateral Movement
    "T1021": {"name": "Remote Services",                        "tactic": "Lateral Movement","sub": None},
    "T1021.002": {"name": "Remote Services: SMB/Windows Admin Shares","tactic": "Lateral Movement","sub": "T1021"},
    "T1021.001": {"name": "Remote Services: Remote Desktop Protocol","tactic": "Lateral Movement","sub": "T1021"},
    "T1550":    {"name": "Use Alternate Authentication Material","tactic": "Lateral Movement","sub": None},
    "T1550.002": {"name": "Use Alternate Authentication Material: Pass the Hash","tactic": "Lateral Movement","sub": "T1550"},

    # Collection
    "T1560": {"name": "Archive Collected Data",                 "tactic": "Collection",      "sub": None},
    "T1005": {"name": "Data from Local System",                 "tactic": "Collection",      "sub": None},

    # Command & Control
    "T1071": {"name": "Application Layer Protocol",             "tactic": "Command and Control","sub": None},
    "T1071.004": {"name": "Application Layer Protocol: DNS",    "tactic": "Command and Control","sub": "T1071"},
    "T1071.001": {"name": "Application Layer Protocol: Web Protocols","tactic": "Command and Control","sub": "T1071"},

    # Exfiltration
    "T1030": {"name": "Data Transfer Size Limits",              "tactic": "Exfiltration",    "sub": None},
    "T1041": {"name": "Exfiltration Over C2 Channel",           "tactic": "Exfiltration",    "sub": None},
    "T1052":    {"name": "Exfiltration Over Physical Medium",        "tactic": "Exfiltration",    "sub": None},
    "T1052.001": {"name": "Exfiltration Over Physical Medium: Exfiltration over USB","tactic": "Exfiltration","sub": "T1052"},
    "T1048": {"name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration",    "sub": None},

    # Impact
    "T1531": {"name": "Account Access Removal",                 "tactic": "Impact",          "sub": None},
    "T1485": {"name": "Data Destruction",                       "tactic": "Impact",          "sub": None},
    "T1486": {"name": "Data Encrypted for Impact",              "tactic": "Impact",          "sub": None},
}


ALERT_MITRE_MAP: Dict[str, Dict[str, Any]] = {
    "AUTH_BRUTE_FORCE":          {"id": "T1110.001", "name": "Brute Force: Password Guessing",
                                   "tactic": "Credential Access",
                                   "url": "https://attack.mitre.org/techniques/T1110/001/"},
    "AUTH_FAILURES_THEN_SUCCESS": {"id": "T1110.004", "name": "Brute Force: Credential Stuffing",
                                   "tactic": "Credential Access",
                                   "url": "https://attack.mitre.org/techniques/T1110/004/"},
    "MULTI_ACCOUNT_FAILURES":    {"id": "T1110.003", "name": "Brute Force: Password Spraying",
                                   "tactic": "Credential Access",
                                   "url": "https://attack.mitre.org/techniques/T1110/003/"},
    "HTTP_BRUTE_FORCE":          {"id": "T1110.001", "name": "Brute Force: Password Guessing",
                                   "tactic": "Credential Access",
                                   "url": "https://attack.mitre.org/techniques/T1110/001/"},
    "VPN_BRUTE_FORCE":           {"id": "T1110.001", "name": "Brute Force: Password Guessing",
                                   "tactic": "Credential Access",
                                   "url": "https://attack.mitre.org/techniques/T1110/001/"},
    "CLOUD_BRUTE_FORCE":         {"id": "T1110.004", "name": "Brute Force: Credential Stuffing",
                                   "tactic": "Credential Access",
                                   "url": "https://attack.mitre.org/techniques/T1110/004/"},
    "IMPOSSIBLE_TRAVEL":         {"id": "T1078", "name": "Valid Accounts",
                                   "tactic": "Initial Access",
                                   "url": "https://attack.mitre.org/techniques/T1078/"},
    "ACCOUNT_CREATED":           {"id": "T1136.001", "name": "Create Account: Local Account",
                                   "tactic": "Persistence",
                                   "url": "https://attack.mitre.org/techniques/T1136/001/"},
    "ACCOUNT_DELETED":           {"id": "T1531", "name": "Account Access Removal",
                                   "tactic": "Impact",
                                   "url": "https://attack.mitre.org/techniques/T1531/"},
    "EVENT_LOG_CLEARED":         {"id": "T1070.001", "name": "Indicator Removal: Clear Windows Event Logs",
                                   "tactic": "Defense Evasion",
                                   "url": "https://attack.mitre.org/techniques/T1070/001/"},
    "WHOAMI_EXECUTION":          {"id": "T1082", "name": "System Information Discovery",
                                   "tactic": "Discovery",
                                   "url": "https://attack.mitre.org/techniques/T1082/"},
    "POWERSHELL_EXECUTION":      {"id": "T1059.001", "name": "PowerShell",
                                   "tactic": "Execution",
                                   "url": "https://attack.mitre.org/techniques/T1059/001/"},
    "KERBEROASTING":             {"id": "T1558.003", "name": "Steal or Forge Kerberos Tickets: Kerberoasting",
                                   "tactic": "Credential Access",
                                   "url": "https://attack.mitre.org/techniques/T1558/003/"},
    "ASREP_ROASTING":            {"id": "T1558.004", "name": "Steal or Forge Kerberos Tickets: AS-REP Roasting",
                                   "tactic": "Credential Access",
                                   "url": "https://attack.mitre.org/techniques/T1558/004/"},
    "AD_PRIVILEGE_ESCALATION":   {"id": "T1098", "name": "Account Manipulation",
                                   "tactic": "Persistence",
                                   "url": "https://attack.mitre.org/techniques/T1098/"},
    "S4U_ABUSE":                 {"id": "T1134.001", "name": "Access Token Manipulation: Token Impersonation/Theft",
                                   "tactic": "Privilege Escalation",
                                   "url": "https://attack.mitre.org/techniques/T1134/001/"},
    "BEACONING":                 {"id": "T1071", "name": "Application Layer Protocol",
                                   "tactic": "Command and Control",
                                   "url": "https://attack.mitre.org/techniques/T1071/"},
    "LATERAL_MOVEMENT":          {"id": "T1021", "name": "Remote Services",
                                   "tactic": "Lateral Movement",
                                   "url": "https://attack.mitre.org/techniques/T1021/"},
    "PASS_THE_HASH":             {"id": "T1550.002", "name": "Use Alternate Authentication Material: Pass the Hash",
                                   "tactic": "Lateral Movement",
                                   "url": "https://attack.mitre.org/techniques/T1550/002/"},
    "PORT_SCAN":                 {"id": "T1046", "name": "Network Service Discovery",
                                   "tactic": "Discovery",
                                   "url": "https://attack.mitre.org/techniques/T1046/"},
    "DNS_TUNNELING":             {"id": "T1071.004", "name": "Application Layer Protocol: DNS",
                                   "tactic": "Command and Control",
                                   "url": "https://attack.mitre.org/techniques/T1071/004/"},
    "WEB_RECONNAISSANCE":        {"id": "T1595.001", "name": "Active Scanning: Scanning IP Blocks",
                                   "tactic": "Reconnaissance",
                                   "url": "https://attack.mitre.org/techniques/T1595/001/"},
    "SQL_INJECTION":             {"id": "T1190", "name": "Exploit Public-Facing Application",
                                   "tactic": "Initial Access",
                                   "url": "https://attack.mitre.org/techniques/T1190/"},
    "DIRECTORY_TRAVERSAL":       {"id": "T1083", "name": "File and Directory Discovery",
                                   "tactic": "Discovery",
                                   "url": "https://attack.mitre.org/techniques/T1083/"},
    "COMMAND_INJECTION":         {"id": "T1059", "name": "Command and Scripting Interpreter",
                                   "tactic": "Execution",
                                   "url": "https://attack.mitre.org/techniques/T1059/"},
    "WEBSHELL":                  {"id": "T1505.003", "name": "Server Software Component: Web Shell",
                                   "tactic": "Persistence",
                                   "url": "https://attack.mitre.org/techniques/T1505/003/"},
    "CLOUD_PERSISTENCE":         {"id": "T1136", "name": "Create Account",
                                   "tactic": "Persistence",
                                   "url": "https://attack.mitre.org/techniques/T1136/"},
    "LARGE_DATA_EXFIL":          {"id": "T1030", "name": "Data Transfer Size Limits",
                                   "tactic": "Exfiltration",
                                   "url": "https://attack.mitre.org/techniques/T1030/"},
    "USB_INSERTION":             {"id": "T1052.001", "name": "Exfiltration Over Physical Medium: Exfiltration over USB",
                                   "tactic": "Exfiltration",
                                   "url": "https://attack.mitre.org/techniques/T1052/001/"},
    "SYSMON_SUSPICIOUS_PROCESS": {"id": "T1218", "name": "System Binary Proxy Execution",
                                   "tactic": "Defense Evasion",
                                   "url": "https://attack.mitre.org/techniques/T1218/"},
    "ATTACK_CHAIN":              {"id": "Multiple", "name": "Multi-Stage Attack",
                                   "tactic": "Multiple",
                                   "url": "https://attack.mitre.org/"},
}


def get_mitre_mapping(alert_type: str) -> Dict[str, Any]:
    """Return MITRE ATT&CK mapping for a detection type.

    The registry is the single authoritative source for a technique's name and
    tactic.  ``basis`` is retained for backward compatibility; ``provenance``
    makes the epistemic status explicit: heuristic alert-type associations are
    INFERRED, never presented as directly observed adversary behaviour.
    """
    mapping = dict(ALERT_MITRE_MAP.get(alert_type, {
        "id":     "Unknown",
        "name":   "Unknown",
        "tactic": "Unknown",
        "url":    "",
    }))
    tid = mapping.get("id")
    registry_entry = TECHNIQUE_REGISTRY.get(tid)
    if registry_entry:
        mapping["name"] = registry_entry["name"]
        mapping["tactic"] = registry_entry["tactic"]
    mapping["basis"] = _MAPPING_BASIS
    mapping["provenance"] = "INFERRED" if tid not in _SENTINEL_IDS else "NOT_MAPPED"
    mapping["attack_version"] = "14.1"
    mapping["mapping_source"] = "cluestream.mitre.ALERT_MITRE_MAP"
    mapping["explanation"] = (
        "Analytical association from the alert type and its evidence; the "
        "technique is not directly observed. Support: " + alert_type
    )
    return mapping


def mitre_display(mapping: Dict[str, Any]) -> Dict[str, str]:
    """Canonical, single-source-of-truth display fields for all output formats.

    Reports should use this helper so technique IDs, names, tactics and
    provenance cannot diverge between CLI, JSON/HTML/TXT/PDF/DOCX exports.
    """
    m = mapping or {}
    tid = str(m.get("id") or "")
    reg = TECHNIQUE_REGISTRY.get(tid, {})
    return {
        "id": tid,
        "name": str(reg.get("name") or m.get("name") or "Unknown"),
        "tactic": str(reg.get("tactic") or m.get("tactic") or "Unknown"),
        "provenance": str(m.get("provenance") or "INFERRED"),
        "attack_version": str(m.get("attack_version") or "14.1"),
    }


def build_mitre_coverage(alerts: List[Dict]) -> Dict[str, Any]:
    """
    Build a MITRE coverage report from detected alerts.
    Returns:
      - technique_heatmap: {technique_id: {name, tactic, count, severity}}
      - tactic_coverage: {tactic: {count, techniques}}
      - unique_techniques: int
    """
    heatmap: Dict[str, Dict] = {}
    tactic_counts: Dict[str, int] = {}

    for alert in alerts:
        mitre = alert.get("mitre_attack") or {}
        tid = mitre.get("id")
        if tid in _SENTINEL_IDS:
            continue

        sev = str(alert.get("severity", "LOW")).upper()
        # Registry is the single source of truth for name and tactic; alert
        # values are only a fallback for IDs not present in the registry.
        display = mitre_display(mitre)
        entry = heatmap.setdefault(tid, {
            "id":       tid,
            "name":     display["name"],
            "tactic":   display["tactic"],
            "provenance": display["provenance"],
            "attack_version": display["attack_version"],
            "count":    0,
            "max_severity": "LOW",
            "alerts":   [],
        })
        entry["count"] += 1
        entry["alerts"].append(alert.get("alert_id", ""))
        sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        if sev_rank.get(sev, 0) > sev_rank.get(entry["max_severity"], 0):
            entry["max_severity"] = sev

        tactic = display["tactic"]
        tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1

    # Build tactic summary. ``count`` is retained for backward compatibility
    # and means ALERT hits (not unique techniques); explicit fields are added.
    tactic_coverage: Dict[str, Dict] = {}
    for t in MITRE_TACTICS:
        techs = [v for v in heatmap.values() if v.get("tactic") == t]
        tactic_coverage[t] = {
            "count":      tactic_counts.get(t, 0),
            "alert_count": tactic_counts.get(t, 0),
            "technique_count": len(techs),
            "techniques": [v["id"] for v in techs],
        }

    return {
        "technique_heatmap": heatmap,
        "tactic_coverage":   tactic_coverage,
        "unique_techniques": len(heatmap),
        "total_hits":        sum(v["count"] for v in heatmap.values()),
    }


def export_navigator_layer(alerts: List[Dict], scan_id: str = "") -> Dict[str, Any]:
    """Export ATT&CK Navigator layer JSON v4.5 from detected alerts."""
    techniques: List[Dict] = []
    seen: Dict[str, int] = {}

    for alert in alerts:
        mitre = alert.get("mitre_attack") or {}
        tid = mitre.get("id", "")
        if tid in _SENTINEL_IDS:
            continue
        seen[tid] = seen.get(tid, 0) + 1

    sev_colors = {
        "CRITICAL": "#ff4757",
        "HIGH":     "#ff6b35",
        "MEDIUM":   "#ffd32a",
        "LOW":      "#7bed9f",
    }

    # Build coverage map {tid: max_severity}
    sev_map: Dict[str, str] = {}
    for alert in alerts:
        mitre = alert.get("mitre_attack") or {}
        tid = mitre.get("id", "")
        if tid in _SENTINEL_IDS:
            continue
        sev = str(alert.get("severity", "LOW")).upper()
        sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        if sev_rank.get(sev, 0) > sev_rank.get(sev_map.get(tid, "LOW"), 0):
            sev_map[tid] = sev

    # Offline pinned reference provides tactics for techniques outside the
    # built-in registry (Sigma/vendor mappings), so Navigator layers are not
    # silently missing tactic columns.
    from .mitre_validate import PINNED_ATTACK_VERSION, load_reference
    ref_techs = load_reference()["techniques"]

    for tid, sev in sev_map.items():
        tech_info = TECHNIQUE_REGISTRY.get(tid, {})
        tactic = tech_info.get("tactic", "")
        if not tactic and tid in ref_techs:
            tactics = ref_techs[tid].get("tactics") or []
            if tactics:
                # Navigator expects the tactic slug; use the first associated
                # tactic deterministically.
                tactic = tactics[0].replace("-", " ").title()
        tactic_slug = tactic.lower().replace(" ", "-")
        entry: Dict[str, Any] = {
            "techniqueID": tid,
            "color":       sev_colors.get(sev, "#7bed9f"),
            "comment":     (f"Detected {seen.get(tid, 1)} time(s) — Severity: {sev} "
                            f"— mapping provenance: INFERRED (ATT&CK {PINNED_ATTACK_VERSION})"),
            "enabled":     True,
            "score":       seen.get(tid, 1),
        }
        if tactic_slug:
            entry["tactic"] = tactic_slug
        techniques.append(entry)

    return {
        "name":        f"CLUESTREAM — {scan_id}",
        "versions":    {"attack": PINNED_ATTACK_VERSION, "navigator": "4.9", "layer": "4.5"},
        "domain":      "enterprise-attack",
        "description": f"CLUESTREAM {VERSION} detection coverage — Scan {scan_id}",
        "techniques":  techniques,
        "gradient": {
            "colors": ["#ffffff", "#ff4757"],
            "minValue": 0,
            "maxValue": 10,
        },
        "legendItems": [
            {"label": "CRITICAL", "color": "#ff4757"},
            {"label": "HIGH",     "color": "#ff6b35"},
            {"label": "MEDIUM",   "color": "#ffd32a"},
            {"label": "LOW",      "color": "#7bed9f"},
        ],
        "metadata": [],
        "links":    [],
        "showTacticRowBackground": True,
        "tacticRowBackground":     "#1a2a3a",
        "selectTechniquesAcrossTactics": False,
        "selectSubtechniquesWithParent": False,
    }


def map_to_mitre(alerts: List[Dict]) -> Dict[str, Any]:
    """Legacy-compatible entry point."""
    return build_mitre_coverage(alerts)
