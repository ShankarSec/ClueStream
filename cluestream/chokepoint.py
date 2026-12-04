"""Attack-chain choke-point analysis.

Given a canonical report, rank the evidence items or chain stages whose removal
would break the largest number of modelled attack chains.  The simulation runs
on in-memory data; no source report or live environment is changed.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List


def _evidence_id(item: Any) -> str:
    if isinstance(item, dict):
        return str(item.get("event_id") or item.get("raw_sha256") or item.get("line_number") or "")
    return str(item or "")


def _chains(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for chain in report.get("attack_chains") or []:
        if not isinstance(chain, dict):
            continue
        stages = []
        for stage in chain.get("stages") or []:
            if not isinstance(stage, dict):
                continue
            stages.append({
                "stage": str(stage.get("stage_name") or ""),
                "evidence": sorted({e for e in (_evidence_id(x) for x in stage.get("evidence") or []) if e}),
            })
        if stages:
            out.append({"chain_id": str(chain.get("chain_id") or ""), "stages": stages})
    return out


def analyze_chokepoints(report_path: str | Path, *, top_n: int = 10) -> Dict[str, Any]:
    """Return a ranked, simulated choke-point list derived from a report."""
    path = Path(report_path)
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    chains = _chains(data)
    if not chains:
        return {
            "epistemic_status": "NOT ASSESSED",
            "note": "No attack chains with evidence were present in the supplied report.",
            "chains_total": 0, "controls": [],
        }

    evidence_frequency: Counter = Counter()
    stage_frequency: Counter = Counter()
    for chain in chains:
        for stage in chain["stages"]:
            if stage["stage"]:
                stage_frequency[stage["stage"]] += 1
            for evidence in stage["evidence"]:
                evidence_frequency[evidence] += 1

    candidates: List[Dict[str, Any]] = []
    for control, freq in evidence_frequency.most_common(500):
        broken = sum(1 for c in chains if control in
                     {e for s in c["stages"] for e in s["evidence"]})
        affected = sorted({s["stage"] for c in chains for s in c["stages"]
                           if control in s["evidence"] and s["stage"]})
        candidates.append({"kind": "EVIDENCE", "control": control,
                           "frequency": freq, "chains_broken": broken,
                           "stages_affected": affected})
    for control, freq in stage_frequency.most_common(500):
        broken = sum(1 for c in chains if any(s["stage"] == control for s in c["stages"]))
        candidates.append({"kind": "STAGE", "control": control,
                           "frequency": freq, "chains_broken": broken,
                           "stages_affected": [control]})

    candidates.sort(key=lambda x: (-x["chains_broken"], -x["frequency"], x["kind"], x["control"]))
    total = len(chains)
    for item in candidates:
        item["chains_total"] = total
        item["share_pct"] = round(100.0 * item["chains_broken"] / total, 1) if total else 0.0
        item["epistemic_status"] = "SIMULATED"

    return {
        "epistemic_status": "DERIVED",
        "note": ("Simulated removal from the report model only. Breaking a graph chain "
                 "does not prove that a control would stop an attacker in a live environment."),
        "source_report": path.name,
        "chains_total": total,
        "controls": candidates[:max(1, top_n)],
    }


def format_chokepoints(result: Dict[str, Any]) -> str:
    lines = ["CLUESTREAM ATTACK-CHAIN CHOKE POINTS", "=" * 56,
             f"Chains modelled: {result['chains_total']}", "",
             f"{'Kind':<10}{'Chains broken':>15}{'Share':>8}  Control"]
    for item in result["controls"]:
        lines.append(f"{item['kind']:<10}{item['chains_broken']:>15}"
                     f"{item['share_pct']:>7.1f}%  {item['control']}")
    lines += ["", result["note"]]
    return "\n".join(lines)
