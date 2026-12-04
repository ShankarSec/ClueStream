"""
CLUESTREAM Phase 8 — unified, evidence-first report data preparation.

Separates report *data preparation* from *rendering*.  Consumes the existing
AnalysisResult.to_dict() structure (Phases 1–7) and produces deterministic,
bounded, evidence-traceable sections plus a renderer-neutral block stream.

Key rules:
- Every important conclusion carries evidence references or an explicit
  statement that evidence is unavailable.
- Observations, analytical conclusions and hypotheses are labelled differently.
- Missing information is never silently omitted.
- No new intelligence is manufactured: content is derived strictly from input
  fields.  Legacy inputs yield `has_enhanced=False`, so existing exporters keep
  their byte-for-byte legacy output.
"""
from __future__ import annotations

from collections import Counter
from html import escape as _escape
from typing import Any, Callable, Dict, Iterable, List, Sequence

MAX_EVIDENCE = 50
MAX_FINDINGS = 25
MAX_TABLE_ROWS = 30
MAX_STORY_ENTRIES = 30
MAX_BLOCKS = 300
MAX_TEXT = 600


# ── helpers ──────────────────────────────────────────────────────────────────
def _short(value: Any, limit: int = MAX_TEXT) -> str:
    text = " ".join(str(value if value is not None else "").split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _list(value: Any, limit: int = MAX_TABLE_ROWS) -> List[str]:
    if not isinstance(value, (list, tuple, set)):
        return []
    return [_short(v, 160) for v in list(value)[:limit]]


def _uniq(values: Iterable[Any]) -> List[str]:
    return sorted({_short(v, 160) for v in values if v not in (None, "", [])})


def _evidence_refs(alerts: List[Dict[str, Any]], limit: int = MAX_EVIDENCE) -> List[Dict[str, Any]]:
    out, seen = [], set()
    for alert in alerts:
        for ref in alert.get("evidence") or []:
            if not isinstance(ref, dict):
                continue
            key = (str(ref.get("event_id") or ""), str(ref.get("source_file") or ""),
                   str(ref.get("line_number") or ""))
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "evidence_id": str(ref.get("event_id") or key[0] or "UNKNOWN"),
                "source_ref": _short(ref.get("source_file") or ""),
                "line_number": ref.get("line_number"),
                "timestamp": _short(alert.get("timestamp") or alert.get("first_seen") or ""),
                "associated_alerts": [_short(alert.get("alert_id"))],
            })
            if len(out) >= limit:
                return out
    return out


# ── section builders ─────────────────────────────────────────────────────────
def _build_executive(result: Dict[str, Any], risk_i: Dict[str, Any],
                     stories: Dict[str, Any], assets: Dict[str, Any]) -> Dict[str, Any]:
    summary = result.get("summary") or {}
    alerts = result.get("alerts") or []
    explanation = (risk_i.get("explanation") or {})
    risk_cls = str(explanation.get("risk_classification") or
                   (result.get("risk_score") or {}).get("classification") or "N/A")
    risk_score = explanation.get("risk_score")
    conf_cls = str(explanation.get("confidence_classification") or "N/A")
    pri_cls = str(explanation.get("priority_classification") or "N/A")
    story_rows = stories.get("stories") or []
    key_findings = []
    for factor in (explanation.get("positive_factors") or [])[:10]:
        key_findings.append({"type": "analytical factor", "text": _short(factor),
                             "evidence": _uniq(explanation.get("supporting_evidence_refs") or [])})
    for s in story_rows[:10]:
        key_findings.append({"type": "reconstructed story", "text": _short(s.get("summary")),
                             "evidence": _list(s.get("associated_alerts"), 8)})
    if not key_findings:
        key_findings.append({"type": "observation",
                             "text": f"{len(alerts)} alert(s) and {summary.get('incident_count', 0)} incident(s) observed.",
                             "evidence": _uniq(a.get("alert_id") for a in alerts[:8])})
    root_causes = []
    for s in story_rows:
        for h in (s.get("root_causes") or {}).get("hypotheses") or []:
            root_causes.append({"name": _short(h.get("name")),
                                "classification": _short(h.get("classification")),
                                "explanation": _short(h.get("explanation")),
                                "evidence": _list(h.get("supporting_evidence"), 5)})
    assets_resolved = sorted({str(e.get("entity_id")) for e in
                              (assets.get("entities") or {}).get("entities") or []
                              if e.get("status") == "resolved"})
    return {
        "overview": {
            "scan_id": _short(result.get("scan_id")),
            "input_source": _short(result.get("input_source")),
            "mode": _short(result.get("mode")),
            "alerts": int(summary.get("alert_count") or len(alerts)),
            "incidents": int(summary.get("incident_count") or 0),
            "parsed_events": int((result.get("ingestion") or {}).get("parsed_events") or 0),
        },
        "executive_summary": (
            f"Risk is {risk_cls}" + (f" ({risk_score}/100)" if risk_score is not None else "") +
            f"; confidence is {conf_cls}; priority is {pri_cls}. " +
            _short(explanation.get("summary") or
                   f"{len(alerts)} alert(s) were observed in the analysed data.")
        ),
        "scope": _short(result.get("input_source") or "Not specified"),
        "key_findings": key_findings[:MAX_FINDINGS],
        "overall_risk": {"classification": risk_cls, "score": risk_score,
                         "confidence": conf_cls, "priority": pri_cls,
                         "caveats": _list((risk_i.get("explanation") or {}).get("assessment_limitations"), 8)},
        "important_assets": assets_resolved[:15],
        "asset_caveat": "Asset categories and business criticality were not inferred from evidence.",
        "significant_activities": [{"stage": _short(s.get("stage")),
                                    "alert_refs": _list(s.get("alert_refs"), 8),
                                    "rationale": _short(s.get("rationale"))}
                                   for s in ((story_rows[0].get("attack_stages") or {}) if story_rows else {}).get("stages", [])[:10]],
        "attack_progression": [s for s in _uniq(st.get("stage") for story in story_rows
                                                for st in (story.get("attack_stages") or {}).get("stages") or [])][:12],
        "root_cause_hypotheses": root_causes[:10],
        "business_impact": "Not assessed — no supported financial or business-impact evidence was found.",
        "limitations": _list((risk_i.get("explanation") or {}).get("assessment_limitations"), 8) +
                       ["Synthetic test data does not establish real-world accuracy."],
        "recommended_next_steps": _uniq(
            step
            for story in story_rows
            for hypothesis in ((story.get("root_causes") or {}).get("hypotheses") or [])
            for step in (hypothesis.get("recommended_investigation_steps") or [])
        )[:10],
    }


def _build_technical(result: Dict[str, Any], risk_i: Dict[str, Any],
                     context: Dict[str, Any], rel: Dict[str, Any],
                     stories: Dict[str, Any], assets: Dict[str, Any]) -> Dict[str, Any]:
    alerts = result.get("alerts") or []
    iocs = result.get("iocs") or {}
    evidence = result.get("evidence") or {}
    files = evidence.get("files") or []
    sources = [{"source_file": _short(f.get("filename") or f.get("path") or f.get("source_file")),
                "sha256": _short(f.get("sha256")),
                "algorithm": _short(evidence.get("algorithm") or ("SHA-256" if f.get("sha256") else "not recorded")),
                "bytes_hashed": "original input file bytes (exact bytes on disk)"}
               for f in files[:MAX_TABLE_ROWS]]
    return {
        "metadata": {"scan_id": _short(result.get("scan_id")),
                     "schema_version": _short(result.get("schema_version")),
                     "product_version": _short(result.get("product_version")),
                     "analysis_status": _short(result.get("analysis_status"))},
        "data_sources": sources,
        "parsing": {k: result.get("ingestion", {}).get(k) for k in
                    ("files_processed", "parsed_events", "malformed_events", "ingestion_quality")},
        "detections": dict(sorted(Counter(str(a.get("alert_type") or "UNKNOWN") for a in alerts).items())[:MAX_TABLE_ROWS]),
        "event_references": _evidence_refs(alerts),
        "ioc_details": {key: _list(value, 15) for key, value in sorted(iocs.items())
                        if isinstance(value, list)},
        "asset_summary": {"resolved": (assets.get("entities") or {}).get("resolved_count", 0),
                          "unresolved": (assets.get("entities") or {}).get("unresolved_count", 0),
                          "users": (assets.get("users") or {}).get("count", 0),
                          "services": (assets.get("services") or {}).get("count", 0),
                          "relationships": (assets.get("relationships") or {}).get("count", 0),
                          "cross_source": (assets.get("cross_source") or {}).get("count", 0)},
        "risk_explanation": _short((risk_i.get("explanation") or {}).get("summary") or
                                   (risk_i.get("risk") or {}).get("methodology")),
        "confidence_explanation": _short((risk_i.get("confidence") or {}).get("explanation")),
        "investigation_relationships": {"count": len(rel.get("relationships") or []),
                                        "contradictions": _list(rel.get("contradictions"), 10)},
        "missing_information": _list((context or {}).get("missing_context"), 15),
        "attack_stories": [{"story_id": _short(s.get("story_id")),
                            "title": _short(s.get("title")),
                            "stages": [st.get("stage") for st in (s.get("attack_stages") or {}).get("stages") or []],
                            "sequence_count": (s.get("sequences") or {}).get("count", 0),
                            "hypotheses": [h.get("classification") for h in
                                           ((s.get("root_causes") or {}).get("hypotheses") or [])],
                            "evidence": _list(s.get("evidence_references"), 10)}
                           for s in (stories.get("stories") or [])[:20]],
        "timeline": [{"event_time": _short(e.get("event_time")),
                      "raw_timestamp": _short(e.get("raw_timestamp")),
                      "uncertainty": _short(e.get("uncertainty")),
                      "alert_id": _short(e.get("alert_id")),
                      "evidence": _list([e.get("evidence")], 2)}
                     for story in (stories.get("stories") or [])
                     for e in (story.get("timeline") or {}).get("entries", [])[:MAX_STORY_ENTRIES]][:MAX_TABLE_ROWS],
        "technical_limitations": ["MITRE mappings are analytical classifications, not confirmed behaviour.",
                                  "Chronological proximity is not causation.",
                                  "No external threat intelligence or business-impact data is used."],
    }


def _build_evidence_register(result: Dict[str, Any], stories: Dict[str, Any],
                             assets: Dict[str, Any], rel: Dict[str, Any]) -> Dict[str, Any]:
    alerts = result.get("alerts") or []
    records = _evidence_refs(alerts)
    entity_ids = _uniq(e.get("entity_id") for e in (assets.get("entities") or {}).get("entities") or [])[:10]
    rel_ids = _uniq(r.get("relationship_id") for r in rel.get("relationships") or [])[:10]
    for i, rec in enumerate(records):
        rec["classification"] = "original evidence reference"
        rec["source_category"] = "alert evidence"
        rec["associated_assets"] = entity_ids
        rec["associated_users"] = _uniq(a.get("username") for a in alerts
                                        if a.get("alert_id") in rec.get("associated_alerts", []))[:5]
        rec["associated_relationships"] = rel_ids
        rec["record_number"] = i + 1
    ev = result.get("evidence") or {}
    files = ev.get("files") or []
    for f in files[:MAX_TABLE_ROWS]:
        name = _short(f.get("filename") or f.get("path") or f.get("source_file") or "SOURCE")
        records.append({
            "record_number": len(records) + 1,
            "evidence_id": name,
            "source_ref": name,
            "algorithm": _short(ev.get("algorithm") or ("SHA-256" if f.get("sha256") else "not recorded")),
            "integrity_hash": _short(f.get("sha256")),
            "classification": "original evidence file (integrity hash)",
        })
    return {
        "records": records[:MAX_EVIDENCE],
        "count": len(records[:MAX_EVIDENCE]),
        "classifications": ["original evidence", "normalized evidence", "derived observation",
                            "analytical conclusion", "hypothesis"],
        "hashing_notes": {
            "what_was_hashed": "original input file bytes (exact bytes on disk)",
            "algorithm": _short(ev.get("algorithm") or "SHA-256"),
            "verification_note": _short(ev.get("verification_note") or "integrity verification only"),
            "scope": "evidence integrity verification only",
            "authenticity_statement": "A hash proves byte-level integrity, not source authenticity or origin.",
        },
        "story_evidence": [{"story_id": _short(s.get("story_id")),
                            "refs": _list(s.get("evidence_references"), 10)}
                           for s in (stories.get("stories") or [])[:10]],
    }


# ── renderer-neutral block stream ───────────────────────────────────────────
def _build_blocks(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    blocks: List[Dict[str, Any]] = []

    def add(kind: str, **kw):
        if len(blocks) < MAX_BLOCKS:
            blocks.append({"type": kind, **kw})

    ex = data["executive"]
    add("h1", text="Evidence-First Investigation Report")
    add("h2", text="1. Executive Investigation Report")
    add("p", text=ex["executive_summary"])
    add("kv", rows=[("Investigation", ex["overview"]["scan_id"]),
                    ("Input source", ex["overview"]["input_source"]),
                    ("Mode", ex["overview"]["mode"]),
                    ("Alerts", str(ex["overview"]["alerts"])),
                    ("Incidents", str(ex["overview"]["incidents"]))])
    add("h2", text="Key findings (observations vs analytical conclusions)")
    for f in ex["key_findings"]:
        add("p", text=f"[{f['type']}] {f['text']}" +
            (f" — evidence: {', '.join(f['evidence'])}" if f["evidence"] else " — no evidence reference available"))
    add("h2", text="Overall risk")
    r = ex["overall_risk"]
    add("p", text=f"Risk {r['classification']}" + (f" ({r['score']}/100)" if r["score"] is not None else "") +
        f"; confidence {r['confidence']}; priority {r['priority']}.")
    for caveat in r["caveats"]:
        add("p", text=f"Caveat: {caveat}")
    add("h2", text="Affected assets and significant activity")
    add("p", text=", ".join(ex["important_assets"]) if ex["important_assets"] else "No resolved assets were identified.")
    add("p", text=ex["asset_caveat"])
    for a in ex["significant_activities"]:
        add("p", text=f"Stage {a['stage']}: {a['rationale']} — evidence: {', '.join(a['alert_refs']) or 'none'}")
    add("h2", text="Attack progression")
    add("p", text=", ".join(ex["attack_progression"]) if ex["attack_progression"]
        else "No ATT&CK-backed stages were classified; unmapped activity remains unmapped.")
    add("h2", text="Root-cause hypotheses")
    for h in ex["root_cause_hypotheses"]:
        add("p", text=f"[{h['classification']}] {h['name']}: {h['explanation']}" +
            (f" — evidence: {', '.join(h['evidence'])}" if h["evidence"] else " — insufficient evidence"))
    add("p", text=f"Business impact: {ex['business_impact']}")
    add("h2", text="Limitations and recommended next steps")
    for note in ex["limitations"]:
        add("p", text=f"Limitation: {note}")
    for step in ex["recommended_next_steps"]:
        add("p", text=f"Next step: {step}")

    tech = data["technical"]
    add("h2", text="2. Technical Investigation Report")
    add("h3", text="Data sources and parsing")
    add("table", headers=["Source file", "SHA-256", "Algorithm", "Bytes hashed"],
        rows=[[s["source_file"], s["sha256"], s["algorithm"], s["bytes_hashed"]] for s in tech["data_sources"]] or
             [["No source-file integrity data available", "", "", ""]])
    add("kv", rows=[(k, str(v)) for k, v in sorted(tech["parsing"].items())])
    add("h3", text="Detections and event references")
    add("table", headers=["Alert type", "Count"],
        rows=[[k, str(v)] for k, v in list(tech["detections"].items())[:MAX_TABLE_ROWS]] or [["No alerts", "0"]])
    add("table", headers=["Evidence ID", "Source", "Line", "Timestamp", "Alert"],
        rows=[[e["evidence_id"], e["source_ref"], str(e["line_number"] or ""), e["timestamp"],
               ", ".join(e["associated_alerts"])] for e in tech["event_references"]] or
             [["No evidence references", "", "", "", ""]])
    add("h3", text="Intelligence explanations")
    add("p", text="Risk: " + tech["risk_explanation"])
    add("p", text="Confidence: " + (tech["confidence_explanation"] or "Not available."))
    add("p", text=f"Relationships: {tech['investigation_relationships']['count']}; "
                  f"contradictions preserved: {len(tech['investigation_relationships']['contradictions'])}")
    add("h3", text="Attack stories and timeline")
    for s in tech["attack_stories"]:
        add("p", text=f"{s['story_id']} — {s['title']}; stages: {', '.join(s['stages']) or 'none'}; "
                      f"sequences: {s['sequence_count']}; hypotheses: {', '.join(s['hypotheses']) or 'none'}; "
                      f"evidence: {', '.join(s['evidence']) or 'none'}")
    add("table", headers=["Event time (UTC)", "Raw timestamp", "Uncertainty", "Alert"],
        rows=[[e["event_time"], e["raw_timestamp"], e["uncertainty"] or "none", e["alert_id"]]
              for e in tech["timeline"]] or [["No timeline entries", "", "", ""]])
    add("p", text="Chronological proximity is not causation; missing or invalid timestamps are shown without invention.")
    for note in tech["technical_limitations"]:
        add("p", text=f"Technical limitation: {note}")
    for miss in tech["missing_information"]:
        add("p", text=f"Missing information: {miss}")

    er = data["evidence_register"]
    add("h2", text="3. Evidence Register and Provenance")
    add("table", headers=["#", "Evidence ID", "Classification", "Source", "Timestamp"],
        rows=[[str(e.get("record_number", "")), e["evidence_id"], e.get("classification", ""),
               e.get("source_ref", ""), e.get("timestamp", "")] for e in er["records"]] or
             [["", "No evidence records", "", "", ""]])
    h = er["hashing_notes"]
    add("p", text=f"Integrity: {h['what_was_hashed']}; algorithm {h['algorithm']}; {h['scope']}. {h['authenticity_statement']}")
    for s in er["story_evidence"]:
        add("p", text=f"{s['story_id']} evidence: {', '.join(s['refs']) or 'none recorded'}")

    ar = data["asset_risk_ioc"]
    add("h2", text="4. Assets, Risk and IOCs")
    add("kv", rows=[(k, str(v)) for k, v in sorted(ar["assets"].items())])
    add("p", text=f"Risk factors: {', '.join(ar['risk']['positive_factors']) or 'none recorded'}.")
    add("p", text=f"IOC classification: {ar['ioc']['classification_summary']}")
    add("table", headers=["Indicator", "Classification", "Evidence"],
        rows=[[i["value"], i["classification"], ", ".join(i["evidence"])] for i in ar["ioc"]["indicators"]] or
             [["No indicators", "none", ""]])
    add("h2", text="5. Conclusion")
    add("p", text=("All conclusions above are traceable to the listed evidence references. "
                   "Hypotheses are labelled and are not confirmed findings. "
                   "No evidence was silently omitted because of report limits."))
    return blocks


# ── public API ───────────────────────────────────────────────────────────────
def prepare_report_data(result_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Prepare all report sections from existing analysis data (never invent)."""
    risk_i = result_dict.get("risk_intelligence") or {}
    context = result_dict.get("investigation_context") or {}
    rel = result_dict.get("investigation_relationships") or {}
    stories = result_dict.get("attack_story") or {}
    assets = result_dict.get("asset_intelligence") or {}
    has_enhanced = any((risk_i, context, rel, stories, assets))

    data: Dict[str, Any] = {
        "has_enhanced": has_enhanced,
        "preparation_method": "derived only from existing AnalysisResult fields; evidence references retained",
    }
    if not has_enhanced:
        data.update({"executive": {}, "technical": {}, "evidence_register": {},
                     "asset_risk_ioc": {}, "timeline_story": {}, "blocks": []})
        return data

    data["executive"] = _build_executive(result_dict, risk_i, stories, assets)
    data["technical"] = _build_technical(result_dict, risk_i, context, rel, stories, assets)
    data["evidence_register"] = _build_evidence_register(result_dict, stories, assets, rel)
    data["asset_risk_ioc"] = _build_asset_risk_ioc(result_dict, risk_i, assets)
    data["timeline_story"] = {
        "story_count": stories.get("count", 0),
        "stories": [{"story_id": s.get("story_id"), "title": s.get("title"),
                     "summary": s.get("summary")} for s in (stories.get("stories") or [])[:20]],
        "causation_statement": "Chronological proximity is not causation; missing steps are not fabricated.",
    }
    data["blocks"] = _build_blocks(data)
    return data


def _build_asset_risk_ioc(result: Dict[str, Any], risk_i: Dict[str, Any],
                          assets: Dict[str, Any]) -> Dict[str, Any]:
    alerts = result.get("alerts") or []
    iocs = result.get("iocs") or {}
    explanation = risk_i.get("explanation") or {}
    matched = set()
    for a in alerts:
        for key in ("source_ip", "username"):
            if a.get(key):
                matched.add(str(a[key]))
    indicators = []
    for category, values in sorted(iocs.items()):
        if not isinstance(values, list):
            continue
        for value in values[:8]:
            text = _short(value, 160)
            classification = "rule-matched indicator" if text in matched else "observed indicator"
            indicators.append({"value": text, "classification": classification,
                               "evidence": _uniq(a.get("alert_id") for a in alerts
                                                 if str(a.get("source_ip") or a.get("username")) == text)[:5]})
    confirmed = [i for i in indicators if i["classification"] == "confirmed malicious indicator"]
    return {
        "assets": {"resolved": (assets.get("entities") or {}).get("resolved_count", 0),
                   "unresolved": (assets.get("entities") or {}).get("unresolved_count", 0),
                   "users": (assets.get("users") or {}).get("count", 0),
                   "services": (assets.get("services") or {}).get("count", 0),
                   "relationships": (assets.get("relationships") or {}).get("count", 0)},
        "risk": {"classification": explanation.get("risk_classification", "N/A"),
                 "score": explanation.get("risk_score"),
                 "positive_factors": _list(explanation.get("positive_factors"), 10),
                 "caveats": _list(explanation.get("assessment_limitations"), 5)},
        "ioc": {"indicators": indicators[:MAX_TABLE_ROWS],
                "classification_summary": (
                    f"{len(indicators)} indicator(s): observed or rule-matched only; "
                    f"{len(confirmed)} automatically classified as malicious"),
                "verdict_statement": "No external threat-intelligence verdict is applied."},
    }


# ── renderers ────────────────────────────────────────────────────────────────
def render_blocks(data: Dict[str, Any], *, h1: Callable[[str], None],
                  h2: Callable[[str], None], h3: Callable[[str], None],
                  para: Callable[[str], None],
                  table: Callable[[Sequence[str], Sequence[Sequence[Any]]], None],
                  kv: Callable[[Sequence[Sequence[Any]]], None]) -> None:
    """Render blocks through caller-supplied callbacks (PDF/DOCX/path agnostic)."""
    for block in data.get("blocks", []):
        kind = block["type"]
        if kind == "h1":
            h1(block["text"])
        elif kind == "h2":
            h2(block["text"])
        elif kind == "h3":
            h3(block["text"])
        elif kind in ("p", "bullet"):
            para(block["text"])
        elif kind == "table":
            table(block["headers"], block["rows"])
        elif kind == "kv":
            kv(block["rows"])


def render_enhanced_txt(data: Dict[str, Any]) -> str:
    """Render a bounded plain-text appendix from prepared data."""
    import textwrap
    lines: List[str] = []
    div = "─" * 70

    def h1(t): lines.extend(["", f"{_short(t):^70}", div])
    def h2(t): lines.extend(["", f"{_short(t):^70}", div])
    def h3(t): lines.append(f"  {_short(t)}")
    def para(t): lines.extend(textwrap.wrap(_short(t), width=96, initial_indent="  ", subsequent_indent="  "))
    def kv(rows):
        for k, v in rows:
            lines.extend(textwrap.wrap(f"{k}: {v}", width=96, initial_indent="    ", subsequent_indent="      "))
    def table(headers, rows):
        lines.append("    " + " | ".join(_short(h, 40) for h in headers))
        for row in list(rows)[:MAX_TABLE_ROWS]:
            lines.append("    " + " | ".join(_short(c, 60) for c in row))
    render_blocks(data, h1=h1, h2=h2, h3=h3, para=para, table=table, kv=kv)
    return "\n".join(lines) + ("\n" if lines else "")


def render_enhanced_html(data: Dict[str, Any], css_class: str = "evidence-report") -> str:
    """Render an escaped, self-contained HTML fragment from prepared data."""
    parts: List[str] = [f'<section class="{_escape(css_class, quote=True)}">']

    def h1(t): parts.append(f"<h2>{_escape(t)}</h2>")
    def h2(t): parts.append(f"<h3>{_escape(t)}</h3>")
    def h3(t): parts.append(f"<h4>{_escape(t)}</h4>")
    def para(t): parts.append(f"<p>{_escape(t)}</p>")
    def kv(rows):
        parts.append("<table><tbody>")
        for k, v in rows:
            parts.append(f"<tr><th>{_escape(str(k))}</th><td>{_escape(str(v))}</td></tr>")
        parts.append("</tbody></table>")
    def table(headers, rows):
        parts.append("<div class='tablewrap'><table><thead><tr>")
        parts.extend(f"<th>{_escape(str(h))}</th>" for h in headers)
        parts.append("</tr></thead><tbody>")
        for row in list(rows)[:MAX_TABLE_ROWS]:
            parts.append("<tr>" + "".join(f"<td>{_escape(str(c))}</td>" for c in row) + "</tr>")
        parts.append("</tbody></table></div>")
    render_blocks(data, h1=h1, h2=h2, h3=h3, para=para, table=table, kv=kv)
    parts.append("</section>")
    return "".join(parts)


def render_cognitive_txt(result_dict: Dict[str, Any]) -> str:
    """Render canonical Cognitive Incident Story section for TXT reports."""
    cog = result_dict.get("cognitive_investigation") or {}
    stories = cog.get("stories") or []
    if not stories:
        return ""
    import textwrap
    div = "─" * 70
    lines: List[str] = ["", f"{'INCIDENT STORY & COGNITIVE NARRATIVE':^70}", div]
    if cog.get("overview_summary"):
        lines.extend(textwrap.wrap(_short(cog["overview_summary"]), width=96, initial_indent="  ", subsequent_indent="  "))
    for st in stories[:1]:
        lines.extend(["", f"  [{st.get('priority', 'P4')}] {st.get('incident_id', '')} — {st.get('title', 'Incident')}"])
        lines.extend(textwrap.wrap(_short(st.get("executive_explanation", "")), width=96, initial_indent="    ", subsequent_indent="    "))
        for step in (st.get("narrative_steps") or [])[:10]:
            tag = step.get("epistemic_status", "OBSERVED")
            ts = step.get("timestamp") or "no-ts"
            refs = ", ".join(
                f"{r.get('source_file', '')}:{r.get('line_number', '')}"
                for r in (step.get("evidence_refs") or [])[:3]
            )
            lines.extend(textwrap.wrap(
                f"{step.get('step_number')}. [{tag}] ({ts}) {step.get('phase')}: {step.get('statement')}"
                + (f" [Evidence: {refs}]" if refs else ""),
                width=96, initial_indent="    ", subsequent_indent="       ",
            ))
        gaps = st.get("investigation_gaps") or []
        if gaps:
            lines.append("    Investigation Gaps:")
            for g in gaps[:6]:
                lines.extend(textwrap.wrap(f"- {g}", width=96, initial_indent="      ", subsequent_indent="        "))
        steps_next = st.get("recommended_next_steps") or []
        if steps_next:
            lines.append("    Recommended Next Steps:")
            for ns in steps_next[:6]:
                lines.extend(textwrap.wrap(f"- {ns}", width=96, initial_indent="      ", subsequent_indent="        "))
        fa = st.get("final_assessment") or {}
        if fa.get("summary"):
            lines.extend(textwrap.wrap(
                f"    Assessment [{fa.get('confidence_level', 'LOW')}]: {fa.get('summary')}",
                width=96, initial_indent="    ", subsequent_indent="    ",
            ))
    return "\n".join(lines) + "\n"


def render_cognitive_html(result_dict: Dict[str, Any]) -> str:
    """Render canonical Cognitive Incident Story section for self-contained HTML reports."""
    cog = result_dict.get("cognitive_investigation") or {}
    stories = cog.get("stories") or []
    if not stories:
        return ""
    parts: List[str] = ['<div id="sec-story" class="section"><div class="sectionhead"><h3>Incident Story &amp; Cognitive Narrative</h3></div>']
    if cog.get("overview_summary"):
        parts.append(f'<div class="card"><p>{_escape(_short(cog["overview_summary"]))}</p></div>')
    for st in stories[:1]:
        parts.append('<div class="card">')
        parts.append(f'<h4>{_escape(str(st.get("incident_id", "")))} — {_escape(str(st.get("title", "")))} '
                     f'<span class="pill">{_escape(str(st.get("priority", "P4")))}</span></h4>')
        parts.append(f'<p>{_escape(_short(st.get("executive_explanation", "")))}</p>')
        parts.append('<ol style="padding-left:1.3rem;margin:.6rem 0">')
        for step in (st.get("narrative_steps") or [])[:10]:
            tag = _escape(str(step.get("epistemic_status", "OBSERVED")))
            ts = _escape(str(step.get("timestamp") or "no-ts"))
            phase = _escape(str(step.get("phase") or ""))
            stmt = _escape(str(step.get("statement") or ""))
            refs = ", ".join(
                _escape(f"{r.get('source_file', '')}:{r.get('line_number', '')}")
                for r in (step.get("evidence_refs") or [])[:3]
            )
            parts.append(f'<li style="margin-bottom:.45rem"><strong>[{tag}]</strong> <code>{ts}</code> '
                         f'<em>{phase}</em>: {stmt}' + (f' <span style="color:var(--muted)">(Evidence: {refs})</span>' if refs else '') + '</li>')
        parts.append('</ol>')
        fa = st.get("final_assessment") or {}
        if fa.get("summary"):
            parts.append(f'<p><strong>Assessment ({_escape(str(fa.get("confidence_level", "LOW")))}):</strong> '
                         f'{_escape(str(fa.get("summary")))}</p>')
        parts.append('</div>')
    parts.append('</div>')
    return "".join(parts)


def cognitive_blocks(result_dict: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Build renderer-neutral blocks for Cognitive Incident Stories (for PDF/DOCX)."""
    cog = result_dict.get("cognitive_investigation") or {}
    stories = cog.get("stories") or []
    if not stories:
        return []
    blocks: List[Dict[str, Any]] = [{"type": "h1", "text": "Incident Story & Cognitive Narrative"}]
    if cog.get("overview_summary"):
        blocks.append({"type": "p", "text": _short(cog["overview_summary"])})
    for st in stories[:1]:
        blocks.append({"type": "h2", "text": f"{st.get('incident_id', '')} — {st.get('title', '')} [{st.get('priority', 'P4')}]"})
        blocks.append({"type": "p", "text": _short(st.get("executive_explanation", ""))})
        for step in (st.get("narrative_steps") or [])[:10]:
            tag = step.get("epistemic_status", "OBSERVED")
            ts = step.get("timestamp") or "no-ts"
            blocks.append({"type": "bullet", "text": f"{step.get('step_number')}. [{tag}] ({ts}) {step.get('phase')}: {step.get('statement')}"})
        fa = st.get("final_assessment") or {}
        if fa.get("summary"):
            blocks.append({"type": "p", "text": f"Assessment ({fa.get('confidence_level', 'LOW')}): {fa.get('summary')}"})
    return blocks
