"""Analyst-first report intelligence digest.

This module turns an existing ``AnalysisResult.to_dict()`` payload into a short,
prioritised, renderer-neutral brief plus bounded appendices.  It never invents
facts: every conclusion is derived from fields already present in the analysis
result, and unsupported conclusions are explicitly labelled unknown.
"""
from __future__ import annotations

import textwrap

import re
from html import escape as _escape
from typing import Any, Dict, Iterable, List, Sequence

from ..deterministic_intelligence import build_signals
from ._common import _sev_rank

MAX_TECHNIQUES = 10
MAX_IOCS = 10
MAX_EVIDENCE = 10
MAX_RELATIONSHIPS = 10
MAX_STORY_STEPS = 10
MAX_ACTIONS = 10
MAX_STAGES = 12
# Digital renderers (TXT/HTML) keep the complete appendix; print renderers
# apply their own explicit per-table preview cap for page-count control.
MAX_APPENDIX_ROWS = 5000
FULL_TEXT = 2000

_UNKNOWN = "Unknown / insufficient evidence"

_SEV_PRIORITY = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium",
                 "LOW": "Low", "INFO": "Low"}
_PRIORITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Unknown": 0}
_CONF_RANK = {"High": 3, "Medium": 2, "Low": 1, "CRITICAL": 4}


# ── small helpers ─────────────────────────────────────────────────────────────
def _s(value: Any, limit: int = 240) -> str:
    text = " ".join(str(value if value is not None else "").split())
    if not text or text.lower() in {"none", "null", "nan"}:
        return ""
    # Python repr fragments and CSV fields can leak literal None/NaN into
    # narrative fields. Replace standalone missing-value tokens, never
    # substrings of real words such as "Finance".
    text = re.sub(r"\bNone\b", "not recorded", text)
    text = re.sub(r"\bnan\b", "not available", text, flags=re.IGNORECASE)
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _evidence_label(value: Any, limit: int = 120) -> str:
    """Render an evidence reference as identifiers, never as a Python repr.

    Report data may carry evidence as a dict, a list of dicts or a plain id.
    Passing a dict to ``_s`` produced strings such as
    ``"{'alert_id': 'ATTACK-C-...', 'alert_type': ..."`` in every format.
    """
    if isinstance(value, dict):
        for key in ("event_id", "alert_id", "evidence_id", "id", "reference"):
            if value.get(key):
                return _s(value[key], limit)
        return _s(value.get("description") or value.get("summary"), limit)
    if isinstance(value, (list, tuple)):
        labels = [_evidence_label(item, limit) for item in value]
        return ", ".join(_uniq([label for label in labels if label], 3))
    return _s(value, limit)


def _clock(value: Any) -> str:
    text = _s(value, 60)
    match = re.search(r"T(\d{2}:\d{2})", text)
    if match:
        return match.group(1)
    match = re.search(r"\b(\d{2}:\d{2}:\d{2})\b", text)
    return match.group(1)[:5] if match else (text[:10] or "no-time")


def _uniq(values: Iterable[Any], limit: int = 20) -> List[str]:
    seen, out = set(), []
    for value in values:
        text = _s(value, FULL_TEXT)
        if text and text not in seen:
            seen.add(text)
            out.append(text)
        if len(out) >= limit:
            break
    return out


def _confidence_of(result: Dict[str, Any]) -> str:
    risk = result.get("risk_score") or {}
    if risk.get("confidence"):
        return _s(risk.get("confidence"), 80)
    alerts = result.get("alerts") or []
    if alerts:
        try:
            score = max(float(a.get("confidence") or 0) for a in alerts)
        except (TypeError, ValueError):
            score = 0.0
        return f"{score:.0f}% detector confidence (not an intent verdict)"
    return "Not established from supplied evidence"


def _top_recommendations(result: Dict[str, Any], limit: int = MAX_ACTIONS) -> Dict[str, List[str]]:
    candidates: List[str] = []
    for incident in result.get("incidents") or []:
        candidates.extend(incident.get("recommendations") or [])
    for alert in result.get("alerts") or []:
        if alert.get("recommendation"):
            candidates.append(alert["recommendation"])
    cog = result.get("cognitive_investigation") or {}
    for story in cog.get("stories") or []:
        candidates.extend(story.get("recommended_next_steps") or [])
    for story in (result.get("attack_story") or {}).get("stories") or []:
        for hyp in (story.get("root_causes") or {}).get("hypotheses") or []:
            candidates.extend(hyp.get("recommended_investigation_steps") or [])
    immediate, long_term, next_steps = [], [], []
    for candidate in _uniq(candidates, 60):
        text = _s(candidate, FULL_TEXT)
        low = text.lower()
        if any(word in low for word in ("reset", "isolat", "block ", "acquire", "contain", "disable", "revoke")):
            immediate.append(text)
        elif any(word in low for word in ("policy", "training", "architecture", "monitor", "segment", "control", "program")):
            long_term.append(text)
        else:
            next_steps.append(text)
    out = {"immediate": immediate[:5], "next": next_steps[:5], "long_term": long_term[:5]}
    # Keep the global cap explicit even if the three buckets overlap in size.
    total = sum(len(v) for v in out.values())
    if total > limit:
        remaining = limit
        for key in ("immediate", "next", "long_term"):
            take = min(len(out[key]), remaining)
            out[key] = out[key][:take]
            remaining -= take
    return out


# ── section builders ──────────────────────────────────────────────────────────
def _incident_summary(result: Dict[str, Any]) -> Dict[str, Any]:
    alerts = result.get("alerts") or []
    incidents = sorted(result.get("incidents") or [],
                       key=lambda i: -_sev_rank(i.get("severity", "LOW")))
    cog = result.get("cognitive_investigation") or {}
    chains = result.get("attack_chains") or []
    top = incidents[0] if incidents else {}
    story = (cog.get("stories") or [{}])[0]

    what = _s(top.get("description") or story.get("executive_explanation"), FULL_TEXT)
    if not what:
        what = (f"{len(alerts)} rule-based detection(s) across "
                f"{len(result.get('ingestion', {}).get('files', []) or []) or 'the supplied'} source file(s).")

    who = _uniq([u for u in (top.get("affected_users") or [])
                 for u in ([u] if isinstance(u, str) else [])] +
                [a.get("username") for a in alerts], 3)
    systems = _uniq((top.get("affected_hosts") or []) +
                    [a.get("source_ip") for a in alerts], 4)
    dest = _uniq([h for c in chains for h in (c.get("hosts") or [])], 4)

    observed_stages = _uniq((
        stage.get("stage_name")
        for chain in chains
        for stage in (chain.get("stages") or [])
        if stage.get("status") == "Observed"), 6)
    goal = (f"Observed: {', '.join(observed_stages[:3])}. Intent inferred, not confirmed."
            if observed_stages else "Not established from available evidence.")

    evidence = _uniq((
        ref.get("event_id") or f"{ref.get('source_file')}:{ref.get('line_number')}"
        for alert in alerts
        for ref in (alert.get("evidence") or []) if isinstance(ref, dict)), 3)

    actions = _top_recommendations(result, 1)
    action = _s((actions["immediate"] or actions["next"] or actions["long_term"] or
                 ["No defensible action can be derived from the supplied evidence."])[0], FULL_TEXT)

    return {
        "what_happened": what,
        "who": who or ["No user identity established from the evidence"],
        "systems": systems or ["No host identity established from the evidence"],
        "destinations": dest or ["No destination host established from the evidence"],
        "likely_goal": goal,
        "supporting_evidence": evidence or ["No evidence reference available"],
        "confidence": _confidence_of(result),
        "business_impact": "Not assessed — no business-impact evidence was supplied.",
        "recommended_action": action,
    }


def _attack_chain(result: Dict[str, Any]) -> Dict[str, Any]:
    chains = result.get("attack_chains") or []
    chain = chains[0] if chains else {}
    stages = []
    for stage in (chain.get("stages") or [])[:MAX_STAGES]:
        status = _s(stage.get("status"), 40) or "Unknown"
        symbol = "✓" if status == "Observed" else "?" if status in {"Suspected", "Possible"} else "✗"
        why = _s(stage.get("confidence_basis") or stage.get("description") or "status from chain model", 180)
        stages.append({"name": _s(stage.get("stage_name"), 60) or "Unnamed stage",
                       "status": status, "symbol": symbol, "why": why})
    if not stages:
        coverage = (result.get("mitre_coverage") or {}).get("tactic_coverage") or {}
        for tactic, entry in list(sorted(coverage.items()))[:MAX_STAGES]:
            stages.append({"name": _s(tactic, 60), "status": "Observed (MITRE tactic coverage)",
                           "symbol": "✓", "why": f"{entry.get('count', 0)} mapped alert(s)" if isinstance(entry, dict) else "mapped"})
    if not stages:
        stages.append({"name": "No attack stage observed", "status": "Not Observed",
                       "symbol": "✗", "why": "No chain or MITRE tactic coverage in the input"})

    heatmap = (result.get("mitre_coverage") or {}).get("technique_heatmap") or {}
    alerts = result.get("alerts") or []
    rationale = {}
    for alert in alerts:
        tid = (alert.get("mitre_attack") or {}).get("id")
        if tid and tid not in rationale:
            rationale[tid] = _s(alert.get("rationale") or alert.get("description"), FULL_TEXT)
    ranked = sorted(heatmap.items(), key=lambda item: (-int(item[1].get("count") or 0), str(item[0])))
    techniques = []
    for tid, entry in ranked[:MAX_TECHNIQUES]:
        techniques.append({"id": _s(tid, 30), "name": _s(entry.get("name"), FULL_TEXT),
                           "tactic": _s(entry.get("tactic"), 60),
                           "count": int(entry.get("count") or 0),
                           "why": rationale.get(str(tid), "mapped from alert type; not confirmed behaviour")})
    return {
        "stages": stages,
        "techniques": techniques,
        "total_techniques": len(heatmap),
        "chain_id": _s(chain.get("chain_id"), 60),
        "note": (f"Top {len(techniques)} of {len(heatmap)} technique(s) shown. "
                 "Complete mapping is in Appendix A; mappings are analytical leads, not confirmed behaviour."),
    }


def _priority_iocs(result: Dict[str, Any]) -> Dict[str, Any]:
    details = ((result.get("iocs") or {}).get("ioc_details") or {})
    alerts = result.get("alerts") or []
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    seen: Dict[str, Dict[str, Any]] = {}
    for key, detail in sorted(details.items()):
        if not isinstance(detail, dict):
            continue
        value = _s(detail.get("value") or key.split(":", 1)[-1], 160)
        if not value or value in seen:
            continue
        base = _s(detail.get("confidence"), 20).capitalize()
        if base not in _PRIORITY_RANK:
            base = "Low"
        linked = bool(detail.get("alert_linked"))
        priority = "Critical" if linked and base == "High" else (
            "High" if linked and base == "Medium" else (
                "Medium" if linked and base == "Low" else base))
        try:
            occurrences = max(1, int(detail.get("occurrences") or 1))
        except (TypeError, ValueError):
            occurrences = 1
        group = value
        if "." in value and not value[0].isdigit():
            group = ".".join(value.split(".")[-2:])
        elif occurrences > 1:
            group = f"repeated observation ×{occurrences}"
        evidence = _uniq((
            alert.get("alert_id") for alert in alerts
            if value in {_s(alert.get("source_ip")), _s(alert.get("destination_ip")), _s(alert.get("username"))}), 5)
        seen[value] = {
            "value": value, "type": _s(detail.get("subtype") or detail.get("type"), 40) or "indicator",
            "priority": priority, "occurrences": occurrences, "group": group,
            "maliciousness": _s(detail.get("maliciousness"), 40) or "Unassessed",
            "evidence": evidence,
        }
        counts[priority] += 1
    ranked = sorted(seen.values(), key=lambda i: (-_PRIORITY_RANK[i["priority"]],
                                                  -i["occurrences"], i["value"]))
    return {
        "counts": counts,
        "top": ranked[:MAX_IOCS],
        "total": len(seen),
        "note": ("Priority is analytical triage derived from observation confidence, alert linkage "
                 "and repetition. It is not a maliciousness verdict; no reputation lookup was performed."),
    }


def _key_evidence(result: Dict[str, Any]) -> List[Dict[str, str]]:
    alerts = sorted(result.get("alerts") or [],
                    key=lambda a: (-_sev_rank(a.get("severity", "LOW")), -float(a.get("confidence") or 0)))
    out: List[Dict[str, str]] = []
    seen = set()
    for alert in alerts:
        proves = _s(alert.get("rationale") or alert.get("description") or alert.get("name"), FULL_TEXT)
        for ref in (alert.get("evidence") or []):
            if not isinstance(ref, dict):
                continue
            eid = _s(ref.get("event_id") or
                     f"{ref.get('source_file')}:{ref.get('line_number')}", 120)
            if not eid or eid in seen:
                continue
            seen.add(eid)
            out.append({
                "id": eid,
                "source": _s(ref.get("source_file"), FULL_TEXT) or "source not recorded",
                "proves": proves or _s(alert.get("name"), FULL_TEXT),
                "alert": _s(alert.get("alert_id"), 60),
            })
            if len(out) >= MAX_EVIDENCE:
                return out
    if not out:
        for f in ((result.get("evidence") or {}).get("files") or [])[:MAX_EVIDENCE]:
            name = _s(f.get("filename") or f.get("path") or f.get("source_file"), 120)
            if name:
                out.append({"id": name, "source": name,
                            "proves": "source file integrity hash recorded; content finding not asserted",
                            "alert": ""})
    return out[:MAX_EVIDENCE]


def _major_relationships(result: Dict[str, Any]) -> List[Dict[str, str]]:
    chains = result.get("attack_chains") or []
    incidents = result.get("incidents") or []
    rel_data = result.get("investigation_relationships") or {}
    out: List[Dict[str, str]] = []
    for chain in chains:
        for rel in (chain.get("relationships") or []):
            reason = _s(rel.get("reason") or chain.get("summary"), 140)
            out.append({
                "user": ", ".join(_uniq(chain.get("usernames") or [], 2)) or "Not observed",
                "primary_host": ", ".join(_uniq(chain.get("hosts") or [], 2)) or "Not observed",
                "destination": ", ".join(_uniq(chain.get("source_ips") or [], 2)) or "Not observed",
                "communication": reason or "Remote activity (unspecified)",
                "confidence": f"{_s(chain.get('confidence'), 10)}% chain confidence",
                "evidence": ", ".join(_uniq((
                    ref.get("event_id") for stage in (chain.get("stages") or [])
                    for ref in (stage.get("evidence") or []) if isinstance(ref, dict)), 3)) or "none recorded",
            })
    for rel in (rel_data.get("relationships") or [])[:MAX_RELATIONSHIPS]:
        out.append({
            "user": _s(rel.get("user") or rel.get("username"), 80) or "Not observed",
            "primary_host": _s(rel.get("host") or rel.get("source_host"), 80) or "Not observed",
            "destination": _s(rel.get("destination") or rel.get("target"), 80) or "Not observed",
            "communication": _s(rel.get("description") or rel.get("relationship_type") or rel.get("reason"), FULL_TEXT),
            "confidence": _s(rel.get("confidence"), 40) or "not stated",
            "evidence": _evidence_label(rel.get("evidence") or rel.get("evidence_id"), 120) or "none recorded",
        })
    if not out:
        for inc in incidents[:MAX_RELATIONSHIPS]:
            out.append({
                "user": ", ".join(_uniq(inc.get("affected_users") or [], 2)) or "Not observed",
                "primary_host": ", ".join(_uniq(inc.get("affected_hosts") or [], 2)) or "Not observed",
                "destination": ", ".join(_uniq(inc.get("source_ips") or [], 2)) or "Not observed",
                "communication": _s(inc.get("attack_stage") or inc.get("description"), FULL_TEXT) or "No relationship detail",
                "confidence": f"{_s(inc.get('confidence'), 10)}% incident confidence",
                "evidence": ", ".join(_uniq(
                    [_evidence_label(a) for a in (inc.get("alerts") or [])], 3)) or "none recorded",
            })
    return out[:MAX_RELATIONSHIPS]


def _story(result: Dict[str, Any]) -> List[Dict[str, str]]:
    cog = result.get("cognitive_investigation") or {}
    stories = sorted(cog.get("stories") or [],
                     key=lambda s: str(s.get("priority") or "P4"))
    steps: List[Dict[str, str]] = []
    for story in stories:
        for step in (story.get("narrative_steps") or []):
            statement = _s(step.get("statement"), FULL_TEXT)
            if not statement:
                continue
            why = _s((step.get("confidence") or {}).get("reason") or
                     step.get("explanation") or
                     f"{step.get('epistemic_status', 'OBSERVED')} observation", FULL_TEXT)
            refs = _uniq((
                f"{str(ref.get('source_file', '')).split('/')[-1]}:{ref.get('line_number', '')}"
                for ref in (step.get("evidence_refs") or []) if isinstance(ref, dict)), 2)
            steps.append({
                "time": _clock(step.get("timestamp")),
                "event": statement,
                "why": why,
                "evidence": ", ".join(refs) or "no direct reference",
            })
            if len(steps) >= MAX_STORY_STEPS:
                return steps
    if not steps:
        for row in (_common_timeline(result))[:MAX_STORY_STEPS]:
            steps.append({"time": _clock(row.get("timestamp")),
                          "event": _s(row.get("alert_type") or row.get("description"), FULL_TEXT) or "Observed event",
                          "why": _s(row.get("severity"), 40) or "reported severity",
                          "evidence": f"{_s(row.get('source_file'), 80)}:{_s(row.get('line_number'), 20)}"})
    return steps[:MAX_STORY_STEPS]


def _common_timeline(result: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for item in result.get("timeline") or []:
        if isinstance(item, dict):
            rows.append(item)
    for story in (result.get("attack_story") or {}).get("stories") or []:
        for entry in ((story.get("timeline") or {}).get("entries") or []):
            if isinstance(entry, dict):
                rows.append(entry)
    return sorted(rows, key=lambda r: _s(r.get("event_time") or r.get("timestamp")))[:MAX_STORY_STEPS]


def _root_cause(result: Dict[str, Any]) -> Dict[str, Any]:
    hypotheses: List[Dict[str, Any]] = []
    for story in (result.get("attack_story") or {}).get("stories") or []:
        hypotheses.extend((story.get("root_causes") or {}).get("hypotheses") or [])
    supported = [h for h in hypotheses
                 if _s(h.get("classification"), 80).lower() not in
                 {"insufficient evidence", "unknown", "rejected", "unsupported"}
                 and (h.get("supporting_evidence") or [])]
    if not supported:
        explanation = (f"{len(hypotheses)} root-cause hypothesis(ies) were evaluated; "
                       "none is supported by sufficient evidence.")
        detail = _s((hypotheses[0].get("explanation") if hypotheses else ""), FULL_TEXT)
        if detail:
            explanation += " " + detail
        return {"unknown": True, "confidence": "Not established",
                "explanation": explanation, "evidence": []}
    best = sorted(supported, key=lambda h: -len(h.get("supporting_evidence") or []))[0]
    evidence = _uniq((
        e.get("event_id") if isinstance(e, dict) else e
        for e in (best.get("supporting_evidence") or [])), 6)
    return {
        "unknown": False,
        "confidence": _s(best.get("confidence") or best.get("classification") or "stated hypothesis", 80),
        "explanation": _s(best.get("explanation") or best.get("name"), FULL_TEXT),
        "evidence": evidence or ["supporting evidence listed but no event reference supplied"],
    }


def _appendix(result: Dict[str, Any]) -> Dict[str, List[List[str]]]:
    heatmap = (result.get("mitre_coverage") or {}).get("technique_heatmap") or {}
    a = [["ID", "Name", "Tactic", "Hits"]] + [
        [_s(tid, 30), _s(v.get("name"), 100), _s(v.get("tactic"), 60), str(v.get("count", 0))]
        for tid, v in sorted(heatmap.items())][:MAX_APPENDIX_ROWS]
    details = ((result.get("iocs") or {}).get("ioc_details") or {})
    b = [["Indicator", "Type", "Confidence", "Occurrences", "Maliciousness"]] + [
        [_s(v.get("value") or k, 120), _s(v.get("subtype"), 40), _s(v.get("confidence"), 20),
         str(v.get("occurrences", 0)), _s(v.get("maliciousness"), 30) or "Unassessed"]
        for k, v in sorted(details.items()) if isinstance(v, dict)][:MAX_APPENDIX_ROWS]
    relationships = _major_relationships(result)
    c = [["User", "Primary host", "Destination", "Communication", "Confidence", "Evidence"]] + [
        [r["user"], r["primary_host"], r["destination"], r["communication"], r["confidence"], r["evidence"]]
        for r in relationships] + [
        [_s(r.get("user") or r.get("from_alert"), 80), _s(r.get("host"), 80),
         _s(r.get("destination"), 80), _s(r.get("description") or r.get("reason"), 200),
         _s(r.get("confidence"), 40), _s(r.get("evidence"), 100)]
        for r in ((result.get("investigation_relationships") or {}).get("relationships") or [])[:MAX_APPENDIX_ROWS]]
    d = [["Evidence ID", "Source", "Finding"]] + [
        [e["id"], e["source"], e["proves"]]
        for e in _key_evidence(result)] + [
        [_s(ref.get("event_id") or ref.get("source_file"), FULL_TEXT),
         _s(ref.get("source_file"), FULL_TEXT),
         _s(alert.get("name") or alert.get("alert_type"), FULL_TEXT)]
        for alert in (result.get("alerts") or [])
        for ref in (alert.get("evidence") or []) if isinstance(ref, dict)][:MAX_APPENDIX_ROWS]
    e = [["Severity", "Alert ID", "Type", "MITRE", "Finding"]] + [
        [_s(a.get("severity"), 20), _s(a.get("alert_id"), 60), _s(a.get("alert_type"), 60),
         _s((a.get("mitre_attack") or {}).get("id"), 20),
         _s(a.get("name") or a.get("rationale"), FULL_TEXT)]
        for a in sorted(result.get("alerts") or [], key=lambda x: -_sev_rank(x.get("severity", "LOW")))][:MAX_APPENDIX_ROWS]
    for table in (a, b, c, d, e):
        while len(table) > MAX_APPENDIX_ROWS + 1:
            table.pop()
    return {"A": a, "B": b, "C": c, "D": d, "E": e}


# ── public API ────────────────────────────────────────────────────────────────
def build_intelligence(result: Dict[str, Any], *, include_appendix: bool = True) -> Dict[str, Any]:
    """Derive the analyst-first brief and appendices (no new facts).

    ``include_appendix=False`` avoids building the 5,000-row-per-table appendix
    for consumers (such as the narrative profile) that only need the bounded
    brief. The legacy default is unchanged.
    """
    out: Dict[str, Any] = {
        "summary": _incident_summary(result),
        "attack_chain": _attack_chain(result),
        "priority_iocs": _priority_iocs(result),
        "key_evidence": _key_evidence(result),
        "relationships": _major_relationships(result),
        "story": _story(result),
        "root_cause": _root_cause(result),
        "recommendations": _top_recommendations(result),
        "signals": build_signals(result),
        "appendix": _appendix(result) if include_appendix else {},
        "method": ("Derived strictly from existing AnalysisResult fields. Labels distinguish "
                   "observation, analytical inference and hypothesis; unsupported claims state unknown."),
    }
    return out


def brief_blocks(intel: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Renderer-neutral blocks for the primary analyst brief."""
    s = intel["summary"]
    chain = intel["attack_chain"]
    ioc = intel["priority_iocs"]
    blocks: List[Dict[str, Any]] = [
        {"type": "h2", "text": "1. Incident Summary — 30-second brief"},
        {"type": "kv", "rows": [
            ("What happened", s["what_happened"]),
            ("Who was involved", ", ".join(s["who"])),
            ("Systems involved", ", ".join(s["systems"])),
            ("Likely attacker goal", s["likely_goal"]),
            ("Supporting evidence", ", ".join(s["supporting_evidence"])),
            ("Confidence", s["confidence"]),
            ("Business impact", s["business_impact"]),
            ("Recommended action", s["recommended_action"]),
        ]},
        {"type": "h3", "text": "2. Primary Attack Chain"},
    ]
    for stage in chain["stages"]:
        blocks.append({"type": "bullet", "text": f"{stage['symbol']} {stage['name']}: {stage['status']} — {stage['why']}"})
    blocks.append({"type": "p", "text": "Top techniques (max 10):"})
    blocks.append({"type": "table", "headers": ["Technique", "Name", "Tactic", "Hits", "Why it matters"],
                   "rows": [[t["id"], t["name"], t["tactic"], str(t["count"]), t["why"]]
                            for t in chain["techniques"]] or
                           [["-", "No technique mapped", "-", "0", "Unmapped activity remains unmapped"]]})
    blocks.append({"type": "p", "text": chain["note"]})

    blocks.append({"type": "h3", "text": "3. Priority IOC Summary"})
    counts = ioc["counts"]
    blocks.append({"type": "p", "text": " ".join(f"{k}: {v}" for k, v in counts.items())})
    blocks.append({"type": "table", "headers": ["Indicator", "Type", "Priority", "Observations", "Evidence"],
                   "rows": [[i["value"], i["type"], i["priority"], str(i["occurrences"]),
                             ", ".join(i["evidence"]) or "none"] for i in ioc["top"]] or
                           [["-", "no indicator", "Low", "0", "none"]]})
    blocks.append({"type": "p", "text": ioc["note"]})

    blocks.append({"type": "h3", "text": "4. Key Supporting Evidence (top 10)"})
    blocks.append({"type": "table", "headers": ["#", "Evidence ID", "What it proves", "Source"],
                   "rows": [[str(n), e["id"], e["proves"], e["source"]]
                            for n, e in enumerate(intel["key_evidence"], 1)] or
                           [["-", "No evidence reference", "not available", "-"]]})

    blocks.append({"type": "h3", "text": "5. Major Relationships (top 10)"})
    blocks.append({"type": "table", "headers": ["User", "Primary host", "Destination", "Communication", "Confidence", "Evidence"],
                   "rows": [[r["user"], r["primary_host"], r["destination"], r["communication"],
                             r["confidence"], r["evidence"]] for r in intel["relationships"]] or
                           [["Not observed", "Not observed", "Not observed", "No relationship detail", "n/a", "none"]]})

    blocks.append({"type": "h3", "text": f"6. Incident Story (top {MAX_STORY_STEPS} steps)"})
    for step in intel["story"]:
        blocks.append({"type": "bullet", "text": f"{step['time']} {step['event']} — {step['why']} [{step['evidence']}]"})
    if not intel["story"]:
        blocks.append({"type": "p", "text": "No timeline steps were available; nothing was fabricated."})

    root = intel["root_cause"]
    blocks.append({"type": "h3", "text": "7. Most Likely Root Cause"})
    blocks.append({"type": "p", "text": f"Confidence: {root['confidence']}. Explanation: {root['explanation']}"})
    blocks.append({"type": "p", "text": "Evidence: " + ", ".join(root["evidence"])})

    recs = intel["recommendations"]
    blocks.append({"type": "h3", "text": "8. Investigation Recommendations (max 10)"})
    for label, key in (("Immediate", "immediate"), ("Next investigation steps", "next"),
                       ("Long-term improvements", "long_term")):
        for n, action in enumerate(recs[key], 1):
            blocks.append({"type": "bullet", "text": f"{label} {n}. {action}"})
    if not any(recs.values()):
        blocks.append({"type": "p", "text": "No defensible recommendation is supported by the supplied evidence."})

    signals = intel["signals"]
    blocks.append({"type": "h3", "text": "9. Deterministic Intelligence Signals"})
    blocks.append({"type": "p", "text": signals["method"]})
    blocks.append({"type": "table",
                   "headers": ["Cluster", "Technique", "Host / identity", "Alerts", "Window"],
                   "rows": [[c["id"], c["technique"], f"{c['host']} / {c['user']}",
                             str(c["count"]), f"{c['first']} - {c['last']}"]
                            for c in signals["clusters"]] or
                           [["-", "No cluster", "-", "0", "No repeated pattern"]]})
    if signals["anomalies"]:
        for a in signals["anomalies"]:
            blocks.append({"type": "bullet", "text": f"{a['kind']}: {a['title']} — {a['detail']}"})
    else:
        blocks.append({"type": "p", "text": "No volume, rarity or host outlier was detected."})

    blocks.append({"type": "p", "text": intel["method"]})
    return blocks


def appendix_blocks(intel: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Renderer-neutral blocks for Appendices A–E."""
    titles = {
        "A": "Appendix A — All ATT&CK mappings",
        "B": "Appendix B — All IOCs",
        "C": "Appendix C — All relationships",
        "D": "Appendix D — All evidence",
        "E": "Appendix E — Raw detection list",
    }
    blocks: List[Dict[str, Any]] = [{"type": "h2", "text": f"Appendices — bounded supporting detail (up to {MAX_APPENDIX_ROWS:,} rows per table; full values in JSON)"}]
    for key, title in titles.items():
        rows = intel["appendix"][key]
        blocks.append({"type": "h3", "text": f"{title} ({max(0, len(rows) - 1)} row(s))"})
        blocks.append({"type": "table", "headers": rows[0], "rows": rows[1:]})
    blocks.append({"type": "p", "text": ("TXT/HTML appendices retain all rows shown above; PDF/DOCX print "
                                         "appendices show up to 40 rows per table and the JSON export "
                                         "retains the complete data. No truncation is silent.")})
    return blocks


# ── ready-made renderers ──────────────────────────────────────────────────────
def _soft_break(value: Any, width: int) -> List[str]:
    """Wrap a cell without dropping characters, preferring path/word separators."""
    text = _s(value, FULL_TEXT)
    if len(text) <= width:
        return [text]
    out: List[str] = []
    current = ""
    for ch in text:
        current += ch
        if (len(current) >= width and ch in "/\\-_ .,:;") or len(current) >= width:
            out.append(current)
            current = ""
    if current:
        out.append(current)
    return out or [""]


def _aligned_table_txt(headers: Sequence[Any], rows: Sequence[Sequence[Any]],
                       indent: str = "    ", width: int = 120,
                       max_col: int = 70) -> List[str]:
    """Render a pipe table with aligned, fully wrapped columns."""
    heads = [_s(h, FULL_TEXT) for h in headers]
    cells = [[_s(c, FULL_TEXT) for c in row]
             for row in list(rows)[:MAX_APPENDIX_ROWS]]
    cols = max(len(heads), max((len(r) for r in cells), default=0))
    heads += [""] * (cols - len(heads))
    for row in cells:
        row += [""] * (cols - len(row))
    widths = [min(max_col, max([len(heads[i])] +
                              [len(r[i]) for r in cells] or [1])) for i in range(cols)]
    sep = " | "
    avail = max(40, width - len(indent))
    while sum(widths) + len(sep) * (cols - 1) > avail and any(w > 12 for w in widths):
        i = max(range(cols), key=lambda k: widths[k])
        widths[i] = max(12, widths[i] - 2)

    def render(values: Sequence[str]) -> List[str]:
        wrapped = [_soft_break(v, widths[i]) for i, v in enumerate(values)]
        height = max(len(w) for w in wrapped)
        out = []
        for line in range(height):
            parts = []
            for i in range(cols):
                seg = wrapped[i][line] if line < len(wrapped[i]) else ""
                parts.append(seg.ljust(widths[i]) if i < cols - 1 else seg)
            out.append(indent + sep.join(parts))
        return out

    return (render(heads) +
            [indent + "-+-".join("-" * w for w in widths)] +
            [line for row in cells for line in render(row)])


def _dispatch(blocks: Sequence[Dict[str, Any]], *, h2, h3, para, table, kv) -> None:
    for block in blocks:
        kind = block["type"]
        if kind == "h2":
            h2(block["text"])
        elif kind == "h3":
            h3(block["text"])
        elif kind in ("p", "bullet"):
            para(block["text"])
        elif kind == "table":
            table(block["headers"], block["rows"])
        elif kind == "kv":
            kv(block["rows"])


def render_intelligence_txt(intel: Dict[str, Any]) -> str:
    lines: List[str] = []

    def h2(t):
        w = max(70, len(t) + 2)
        lines.extend(["", f"{t:^{w}}", "─" * w])
    def h3(t): lines.extend(["", f"  {t}"])
    def para(t): lines.extend(textwrap.wrap(_s(t, FULL_TEXT), width=120, initial_indent="  ", subsequent_indent="  "))
    def kv(rows):
        for k, v in rows:
            lines.extend(textwrap.wrap(f"  {k}: {v}", width=120, initial_indent="  ", subsequent_indent="    "))
    def table(headers, rows):
        lines.extend(_aligned_table_txt(headers, rows))

    _dispatch(brief_blocks(intel), h2=h2, h3=h3, para=para, table=table, kv=kv)
    return "\n".join(lines) + "\n"


def render_appendix_txt(intel: Dict[str, Any]) -> str:
    lines: List[str] = []

    def h2(t):
        w = max(70, len(t) + 2)
        lines.extend(["", "─" * w, f"{t:^{w}}", "─" * w])
    def h3(t): lines.extend(["", f"  {t}"])
    def para(t): lines.extend(textwrap.wrap(_s(t, FULL_TEXT), width=120, initial_indent="  ", subsequent_indent="  "))
    def table(headers, rows):
        lines.extend(_aligned_table_txt(headers, rows))
    def kv(rows):
        for k, v in rows:
            lines.append(f"  {k}: {v}")

    _dispatch(appendix_blocks(intel), h2=h2, h3=h3, para=para, table=table, kv=kv)
    return "\n".join(lines) + "\n"


def render_intelligence_html(intel: Dict[str, Any], css_class: str = "intelligence-brief") -> str:
    parts = [f'<section id="sec-brief" class="{_escape(css_class, quote=True)}">']

    def h2(t): parts.append(f"<h3>{_escape(t)}</h3>")
    def h3(t): parts.append(f"<h4>{_escape(t)}</h4>")
    def para(t): parts.append(f"<p>{_escape(t)}</p>")
    def kv(rows):
        parts.append("<table><tbody>")
        for k, v in rows:
            parts.append(f"<tr><th>{_escape(str(k))}</th><td>{_escape(_s(v, FULL_TEXT))}</td></tr>")
        parts.append("</tbody></table>")
    def table(headers, rows):
        parts.append("<div class='tablewrap'><table><thead><tr>")
        parts.extend(f"<th>{_escape(str(h))}</th>" for h in headers)
        parts.append("</tr></thead><tbody>")
        for row in list(rows)[:MAX_APPENDIX_ROWS]:
            parts.append("<tr>" + "".join(f"<td>{_escape(_s(c, FULL_TEXT))}</td>" for c in row) + "</tr>")
        parts.append("</tbody></table></div>")

    _dispatch(brief_blocks(intel), h2=h2, h3=h3, para=para, table=table, kv=kv)
    parts.append("</section>")
    return "".join(parts)


def render_appendix_html(intel: Dict[str, Any]) -> str:
    parts = ['<section id="sec-appendix" class="intelligence-appendix">']

    def h2(t): parts.append(f"<h3>{_escape(t)}</h3>")
    def h3(t): parts.append(f"<h4>{_escape(t)}</h4>")
    def para(t): parts.append(f"<p>{_escape(t)}</p>")
    def kv(rows):
        for k, v in rows:
            parts.append(f"<p><strong>{_escape(str(k))}:</strong> {_escape(_s(v))}</p>")
    def table(headers, rows):
        parts.append("<div class='tablewrap'><table><thead><tr>")
        parts.extend(f"<th>{_escape(str(h))}</th>" for h in headers)
        parts.append("</tr></thead><tbody>")
        for row in list(rows)[:MAX_APPENDIX_ROWS]:
            parts.append("<tr>" + "".join(f"<td>{_escape(_s(c, FULL_TEXT))}</td>" for c in row) + "</tr>")
        parts.append("</tbody></table></div>")

    _dispatch(appendix_blocks(intel), h2=h2, h3=h3, para=para, table=table, kv=kv)
    parts.append("</section>")
    return "".join(parts)
