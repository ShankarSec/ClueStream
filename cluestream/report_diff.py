"""Compare two canonical ClueStream reports.

The result is a deterministic, derived change note.  It never claims that a
new alert represents new adversary behaviour; it only describes differences
between two analyses.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict


def _load(path: str | Path) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return json.load(fh)


def _identity(item: Dict[str, Any]) -> str:
    """Stable identity for an alert/incident even when IDs are absent."""
    for key in ("alert_id", "incident_id", "id"):
        if item.get(key):
            return str(item[key])
    raw = json.dumps(item, sort_keys=True, default=str).encode("utf-8", "replace")
    return hashlib.sha256(raw).hexdigest()[:16]


def _index(items: Any) -> Dict[str, Dict[str, Any]]:
    if not isinstance(items, list):
        return {}
    return {_identity(x): x for x in items if isinstance(x, dict)}


def _counts(data: Dict[str, Any]) -> Dict[str, Any]:
    summary = data.get("summary") or {}
    ingestion = data.get("ingestion") or {}
    metrics = data.get("metrics") or {}
    risk = data.get("risk_score") or {}
    return {
        "alerts": int(summary.get("alert_count", len(data.get("alerts") or []))),
        "incidents": int(summary.get("incident_count", len(data.get("incidents") or []))),
        "events": int(ingestion.get("parsed_events", 0)),
        "iocs": int(summary.get("ioc_count", 0)),
        "mitre_techniques": int(summary.get("mitre_technique_count", 0)),
        "evidence_refs": int(metrics.get("evidence_refs", 0)),
        "risk_score": float(risk.get("risk_score", 0) or 0),
    }


def compare_reports(path_a: str | Path, path_b: str | Path) -> Dict[str, Any]:
    """Return a derived change note between two report JSON files."""
    a, b = _load(path_a), _load(path_b)
    ca, cb = _counts(a), _counts(b)
    deltas = {key: round(float(cb.get(key, 0)) - float(ca.get(key, 0)), 3)
              for key in ca}

    alerts_a, alerts_b = _index(a.get("alerts")), _index(b.get("alerts"))
    inc_a, inc_b = _index(a.get("incidents")), _index(b.get("incidents"))
    mitre_a = set((a.get("mitre_coverage") or {}).get("technique_heatmap") or {})
    mitre_b = set((b.get("mitre_coverage") or {}).get("technique_heatmap") or {})

    chains_a = (a.get("attack_chains") or [{}])[0].get("stages", []) if a.get("attack_chains") else []
    chains_b = (b.get("attack_chains") or [{}])[0].get("stages", []) if b.get("attack_chains") else []
    stage_a = {str(s.get("stage_name")): s.get("status") for s in chains_a if isinstance(s, dict)}
    stage_b = {str(s.get("stage_name")): s.get("status") for s in chains_b if isinstance(s, dict)}
    stage_changes = [{"stage": k, "from": stage_a.get(k), "to": stage_b.get(k)}
                     for k in sorted(set(stage_a) | set(stage_b))
                     if stage_a.get(k) != stage_b.get(k)]

    ioc_a = a.get("iocs") or {}
    ioc_b = b.get("iocs") or {}
    ioc_keys = sorted(set(ioc_a) | set(ioc_b))
    ioc_deltas = {
        key: len(ioc_b.get(key) or []) - len(ioc_a.get(key) or [])
        for key in ioc_keys if isinstance(ioc_b.get(key) or ioc_a.get(key), list)
    }

    return {
        "epistemic_status": "DERIVED",
        "note": "Differences between two analyses; not evidence of new adversary behaviour.",
        "left": {"file": Path(path_a).name, "scan_id": a.get("scan_id"), "counts": ca},
        "right": {"file": Path(path_b).name, "scan_id": b.get("scan_id"), "counts": cb},
        "deltas": deltas,
        "alerts_added": sorted(set(alerts_b) - set(alerts_a)),
        "alerts_removed": sorted(set(alerts_a) - set(alerts_b)),
        "incidents_added": sorted(set(inc_b) - set(inc_a)),
        "incidents_removed": sorted(set(inc_a) - set(inc_b)),
        "mitre_techniques_added": sorted(mitre_b - mitre_a),
        "mitre_techniques_removed": sorted(mitre_a - mitre_b),
        "attack_chain_stage_changes": stage_changes,
        "ioc_count_deltas": ioc_deltas,
    }


def format_diff(result: Dict[str, Any]) -> str:
    lines = ["CLUESTREAM REPORT DIFFERENCE NOTE", "=" * 52,
             f"Left : {result['left']['file']} ({result['left']['scan_id'] or 'no scan id'})",
             f"Right: {result['right']['file']} ({result['right']['scan_id'] or 'no scan id'})", "",
             "Metric deltas (right - left):"]
    for key, value in result["deltas"].items():
        lines.append(f"  {key:<22} {value:+}")
    lines += ["", f"Alerts added: {len(result['alerts_added'])}  removed: {len(result['alerts_removed'])}",
              f"Incidents added: {len(result['incidents_added'])}  removed: {len(result['incidents_removed'])}",
              f"MITRE techniques added: {len(result['mitre_techniques_added'])}  removed: {len(result['mitre_techniques_removed'])}",
              f"Attack-chain stage changes: {len(result['attack_chain_stage_changes'])}",
              "", result["note"]]
    return "\n".join(lines)
