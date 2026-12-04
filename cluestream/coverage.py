"""Detection-coverage self-assessment.

Maps the bundled detectors and Sigma rules to ATT&CK tactics and the log
sources they need, then compares that inventory with an optional canonical
report.  The output is an evidence-based self-assessment, not a certification.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

from .core.constants import MITRE_TACTICS
from .detections import registry as _registry
from .sigma import bundled_rules_dir, load_rules

# Catalogue mapping: detector module family -> required log source and tactics.
# This is a static catalogue, not a claim that a detector fired on real data.
FAMILY_META = {
    "authentication": (["auth.log", "Security.evtx", "authd"], ["Credential Access", "Initial Access", "Persistence"]),
    "windows": (["Security.evtx", "Sysmon"], ["Execution", "Defense Evasion", "Persistence"]),
    "active_directory": (["Directory Service events", "Security.evtx"], ["Credential Access", "Privilege Escalation", "Persistence"]),
    "web": (["access.log", "error.log", "IIS logs"], ["Reconnaissance", "Initial Access", "Execution"]),
    "network": (["firewall logs", "netflow"], ["Discovery", "Exfiltration"]),
    "network_capture": (["pcap", "pcapng"], ["Discovery", "Command and Control", "Exfiltration"]),
    "dns": (["DNS logs"], ["Command and Control"]),
    "cloud": (["CloudTrail", "cloud audit logs"], ["Initial Access", "Persistence", "Privilege Escalation"]),
    "behavioral": (["auth.log", "Security.evtx", "netflow"], ["Lateral Movement", "Command and Control"]),
    "extended": (["mixed application logs"], ["Impact", "Credential Access", "Collection"]),
    "chain": (["any correlated alerts"], ["Reconnaissance", "Initial Access", "Impact"]),
}

SOURCE_HINTS = {
    "auth": "auth.log / Security.evtx",
    "security": "Security.evtx",
    "sysmon": "Sysmon",
    "access": "access.log",
    "nginx": "access.log",
    "apache": "access.log",
    "iis": "IIS logs",
    "dns": "DNS logs",
    "firewall": "firewall logs",
    "cloudtrail": "CloudTrail",
    "pcap": "pcap",
}


def _detector_inventory() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for name in sorted(n for n in dir(_registry) if n.startswith("detect_")):
        fn = getattr(_registry, name)
        family = getattr(fn, "__module__", "").rsplit(".", 1)[-1]
        sources, tactics = FAMILY_META.get(family, (["unspecified log source"], []))
        out.append({"detector": name, "family": family,
                    "required_sources": sources, "tactics": tactics})
    return out


def _sigma_inventory() -> List[Dict[str, Any]]:
    rules, _ = load_rules([bundled_rules_dir()])
    return [{"title": getattr(r, "title", ""),
             "level": getattr(r, "level", ""),
             "techniques": list(getattr(r, "techniques", []) or []),
             "tactics": list(getattr(r, "tactics", []) or [])} for r in rules]


def build_coverage(report_path: str | Path | None = None) -> Dict[str, Any]:
    """Build a coverage matrix, optionally annotated with observed report hits."""
    detectors = _detector_inventory()
    rules = _sigma_inventory()
    observed: Dict[str, int] = {}
    input_files: List[str] = []
    if report_path:
        data = json.loads(Path(report_path).read_text(encoding="utf-8", errors="replace"))
        tactic_cov = (data.get("mitre_coverage") or {}).get("tactic_coverage") or {}
        observed = {str(k): int((v or {}).get("count", 0)) for k, v in tactic_cov.items()
                    if isinstance(v, dict)}
        for entry in ((data.get("ingestion") or {}).get("detail") or {}).get("per_file", []) or []:
            if isinstance(entry, dict) and entry.get("path"):
                input_files.append(str(entry["path"]))
        if not input_files:
            manifest = (data.get("evidence") or {}).get("files") or []
            input_files = [str(e.get("filename", "")) for e in manifest if isinstance(e, dict)]

    supplied = " ".join(input_files).lower()
    source_status: Dict[str, str] = {}
    for source, hint in SOURCE_HINTS.items():
        key = hint.split(" / ")[0].lower()
        source_status[hint] = "supplied" if any(part in supplied for part in hint.lower().split(" / ")) else "not supplied"
        _ = key  # explicit key kept for readability of the mapping

    sigma_by_tactic = Counter(t for rule in rules for t in rule["tactics"])
    detector_by_tactic = Counter(
        t for detector in detectors for t in detector["tactics"]
    )
    matrix = []
    for tactic in MITRE_TACTICS:
        hits = observed.get(tactic, 0)
        status = "OBSERVED" if hits else ("CATALOGUED" if sigma_by_tactic[tactic] or detector_by_tactic[tactic] else "NO COVERAGE")
        matrix.append({
            "tactic": tactic,
            "sigma_rules": sigma_by_tactic[tactic],
            "detectors": detector_by_tactic[tactic],
            "observed_hits": hits,
            "status": status,
        })

    return {
        "epistemic_status": "INFERRED",
        "disclaimer": "Evidence-based self-assessment of bundled coverage; not a certification or proof that a technique was used.",
        "detector_count": len(detectors),
        "sigma_rule_count": len(rules),
        "detector_families": dict(Counter(d["family"] for d in detectors)),
        "source_availability": source_status,
        "matrix": matrix,
        "unassessed_sources": sorted(k for k, v in source_status.items() if v == "not supplied"),
        "detectors": detectors if report_path is None else None,
        "sigma_rules": rules if report_path is None else None,
    }


def format_coverage(result: Dict[str, Any]) -> str:
    lines = ["CLUESTREAM COVERAGE SELF-ASSESSMENT", "=" * 60,
             f"Detectors: {result['detector_count']}   Sigma rules: {result['sigma_rule_count']}", "",
             f"{'Tactic':<24}{'Sigma':>7}{'Detrs':>7}{'Hits':>7}  Status"]
    for row in result["matrix"]:
        lines.append(f"{row['tactic']:<24}{row['sigma_rules']:>7}{row['detectors']:>7}"
                     f"{row['observed_hits']:>7}  {row['status']}")
    lines += ["", "Sources not supplied: " + (", ".join(result["unassessed_sources"]) or "none"),
              "", result["disclaimer"]]
    return "\n".join(lines)
