"""
CLUESTREAM — deterministic analyst-first investigation narrative.

This is a thin rendering layer over the existing report intelligence. It does not
invent facts, call external services, or use an LLM. Every displayed item comes
from an existing ``AnalysisResult`` field; every capped section carries explicit
``displayed / omitted / total`` accounting and a pointer to the lossless source.

Design contract (tribunal CASE-RN-20261128-001, conditions C1-C6):
- priority-first ranking; the severity counts table precedes any top-10 table;
- displayed + omitted == total for every capped section;
- one shared model feeds TXT / JSON / HTML / PDF / DOCX;
- all five renderers escape or XML-sanitise values exactly as the legacy writers do.
"""
from __future__ import annotations

import re
import textwrap
from collections import Counter
from html import escape
from typing import Any, Dict, Iterable, List, Sequence

from ._common import _fmt_ts, _ioc_total, _open_write, _template
from .intelligence import _dispatch, _s, build_intelligence

MAX_TOP = 10
MAX_STORY = 20
MAX_STAGES = 12
_LOSSLESS = "incident_report.json (full profile)"

_FAMILY_RE = re.compile(r"[-_][0-9A-Fa-f]{8,12}$")


def check_profile(profile: str) -> None:
    """Fail fast on an unknown report profile."""
    if profile not in ("full", "narrative"):
        raise ValueError(f"unsupported report profile: {profile!r}; choose from full, narrative")


def _family(value: Any) -> str:
    """Deterministic alert family: strip the trailing hex discriminator."""
    text = _s(value, 80) or "UNKNOWN"
    return _FAMILY_RE.sub("", text) or text


def _account(omissions: List[Dict[str, Any]], section: str,
             displayed: int, total: int, source: str = _LOSSLESS) -> int:
    """Record a capped section; return the number of omitted items."""
    shown = max(0, int(displayed))
    full = max(shown, int(total or 0))
    omitted = full - shown
    omissions.append({"section": section, "displayed": shown,
                      "omitted": omitted, "total": full, "source": source})
    return omitted


def _counted(values: Iterable[Any], limit: int = MAX_TOP) -> Dict[str, Any]:
    """Deduplicate with occurrence counts; rank by frequency then value."""
    counts = Counter(_s(v, 160) for v in values if _s(v, 160))
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return {"ranked": ranked, "total": len(ranked),
            "displayed": [{"value": k, "occurrences": n} for k, n in ranked[:limit]]}


def _relationship_total(result: Dict[str, Any]) -> int:
    chains = result.get("attack_chains") or []
    rel = (result.get("investigation_relationships") or {}).get("relationships") or []
    return sum(len(c.get("relationships") or []) for c in chains) + len(rel)


def _alert_clusters(result: Dict[str, Any], omissions: List[Dict[str, Any]],
                    shared_evidence_texts: Sequence[str]) -> Dict[str, Any]:
    alerts = result.get("alerts") or []
    families = _counted((_family(a.get("alert_id") or a.get("alert_type")) for a in alerts))
    linked = [lid for a in alerts for lid in (a.get("linked_alert_ids") or [])]
    linked_families = _counted((_family(x) for x in linked))

    rationale = Counter(_s(a.get("rationale") or a.get("description") or a.get("name"), 240)
                        for a in alerts)
    rationale.pop("", None)
    if rationale:
        text, hits = rationale.most_common(1)[0]
        if any(text[:80] == known[:80] for known in shared_evidence_texts):
            shared = (f"Same detector explanation as section 4 — it covers {hits} of "
                      f"{len(alerts)} alerts; {len(rationale)} distinct explanation(s) in total. "
                      "Per-alert detail is retained in the full JSON report.")
        else:
            shared = (f"{text} — same explanation for {hits} of {len(alerts)} alerts; "
                      f"{len(rationale)} distinct explanation(s) in total. "
                      "Per-alert detail is retained in the full JSON report.")
    else:
        shared = "No detection rationale was recorded in the supplied evidence."

    _account(omissions, "Alert families", len(families["displayed"]), families["total"])
    _account(omissions, "Linked-alert families", len(linked_families["displayed"]),
             linked_families["total"])
    return {
        "alert_families": families["displayed"],
        "alert_family_total": families["total"],
        "linked_alert_count": len(linked),
        "linked_families": linked_families["displayed"],
        "linked_family_total": linked_families["total"],
        "linked_clusters_shown": min(len(linked_families["displayed"]), MAX_TOP),
        "shared_explanation": shared,
        "distinct_explanations": len(rationale),
    }


def build_narrative(result_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Build the bounded, auditable narrative from existing analysis fields."""
    intel = build_intelligence(result_dict, include_appendix=False)
    omissions: List[Dict[str, Any]] = []
    alerts = result_dict.get("alerts") or []

    summary = intel["summary"]
    root = intel["root_cause"]
    ioc = intel["priority_iocs"]
    chain = intel["attack_chain"]
    recs = intel["recommendations"]
    actions: List[Dict[str, str]] = []
    for label, key in (("Immediate", "immediate"), ("Next step", "next"),
                       ("Long term", "long_term")):
        for text in recs.get(key, []):
            if len(actions) >= MAX_TOP:
                break
            actions.append({"category": label, "action": text})
    _account(omissions, "Recommended actions", len(actions),
             sum(len(v) for v in recs.values()))

    # C1: counts table before the top-N table (never hide high/critical items).
    ioc_total = _ioc_total(result_dict.get("iocs") or {})
    _account(omissions, "Priority IOCs", len(ioc["top"]), ioc["total"])
    ioc_groups = _counted(
        (value for key, values in sorted((result_dict.get("iocs") or {}).items())
         for value in (values if isinstance(values, list) else []))
    )

    evidence = intel["key_evidence"]
    evidence_total = sum(len(a.get("evidence") or []) for a in alerts)
    _account(omissions, "Evidence items", len(evidence), evidence_total)
    # Rule 2 / one shared explanation: rationale text is printed once per
    # distinct reason in a compact block, never once per evidence row.
    reason_counts = Counter(e["proves"] for e in evidence)
    shared_evidence_rows = [{"text": text, "count": count}
                            for text, count in reason_counts.most_common(MAX_TOP) if text]
    evidence_rows = [
        {"evidence_id": e["id"], "source": e["source"],
         "what_it_proves": "See 'Why these fired' below", "alert": e.get("alert", "")}
        for e in evidence
    ]

    techniques = chain["techniques"]
    _account(omissions, "MITRE techniques", len(techniques), chain["total_techniques"])

    relationships = intel["relationships"]
    _account(omissions, "Relationships", len(relationships), _relationship_total(result_dict))

    story = intel["story"]
    # Count every source narrative step, not just the capped/selected display
    # rows.  Previously the total was derived from the already-truncated story
    # list, so dropping 45 steps was silently reported as "0 omitted".
    source_steps = sum(
        len(s.get("narrative_steps") or [])
        for s in ((result_dict.get("cognitive_investigation") or {}).get("stories") or [])
    )
    if not source_steps:
        source_steps = sum(
            len((s.get("timeline") or {}).get("entries") or [])
            for s in ((result_dict.get("attack_story") or {}).get("stories") or [])
        )
    story_total = max(len(story), source_steps)
    _account(omissions, "Story steps", len(story), story_total)

    missing = [(_s(x, 200)) for x in
               ((result_dict.get("investigation_context") or {}).get("missing_context") or [])]
    missing = [x for x in missing if x]
    _account(omissions, "Missing-context notes", min(len(missing), 5), len(missing))

    clusters = _alert_clusters(result_dict, omissions,
                               [r["text"] for r in shared_evidence_rows])

    risk = result_dict.get("risk_score") or {}
    return {
        "schema_version": "1.0",
        "profile": "investigation-narrative",
        "generation": {
            "method": "deterministic; derived only from existing AnalysisResult fields; no LLM",
            "caps": {"top": MAX_TOP, "story_steps": MAX_STORY, "stages": MAX_STAGES},
            "omissions_accounted": True,
            "lossless_source": _LOSSLESS,
        },
        "overview": {
            "scan_id": _s(result_dict.get("scan_id")),
            "input_source": _s(result_dict.get("input_source")),
            "started_at": _fmt_ts(result_dict.get("started_at")),
            "completed_at": _fmt_ts(result_dict.get("completed_at")),
            "analysis_status": _s((result_dict.get("summary") or {}).get("analysis_status")),
            "alerts": len(alerts),
            "incidents": (result_dict.get("summary") or {}).get("incident_count", 0),
            "parsed_events": (result_dict.get("summary") or {}).get("parsed_events", 0),
            "overall_risk": _s(risk.get("classification")),
            "risk_score": risk.get("risk_score"),
        },
        "first_page": {
            "incident_summary": summary,
            "root_cause": {
                "confidence": root.get("confidence"),
                "explanation": root.get("explanation"),
                "supporting_evidence": root.get("evidence") or [],
                "missing_evidence": missing[:5],
                "actions": [a["action"] for a in actions[:5]],
            },
            "business_impact": summary.get("business_impact"),
            "top_evidence": evidence_rows,
            "shared_evidence_explanations": shared_evidence_rows,
            "top_iocs": {
                "priority_counts": ioc["counts"],
                "raw_ioc_total": ioc_total,
                "ranked_total": ioc["total"],
                "displayed": ioc["top"],
                "group_counts": [{"value": k, "occurrences": n}
                                 for k, n in ioc_groups["ranked"][:MAX_TOP]],
                "note": ioc["note"],
            },
            "recommended_actions": actions,
        },
        "story": story[:MAX_STORY],
        "relationships": relationships[:MAX_TOP],
        "attack_chain": {
            "stages": chain["stages"][:MAX_STAGES],
            "techniques": techniques[:MAX_TOP],
            "technique_total": chain["total_techniques"],
            "note": chain["note"],
        },
        "alert_clusters": clusters,
        "omissions": omissions,
        "provenance": {
            "method": intel["method"],
            "note": ("Counts are observation/priority triage, not maliciousness verdicts. "
                     "MITRE mappings are analytical leads. No external enrichment was used."),
        },
    }


def narrative_blocks(n: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Renderer-neutral blocks shared by PDF and DOCX."""
    blocks: List[Dict[str, Any]] = []
    fp = n["first_page"]
    over = n["overview"]

    def table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> None:
        blocks.append({"type": "table", "headers": list(headers),
                       "rows": [[_s(c, 200) for c in row] for row in rows]})

    blocks.append({"type": "h2", "text": "1. Incident Summary — 30-second brief"})
    s = fp["incident_summary"]
    blocks.append({"type": "kv", "rows": [
        ("What happened", s["what_happened"]),
        ("Who was involved", ", ".join(s["who"])),
        ("Systems involved", ", ".join(s["systems"])),
        ("Likely attacker goal", s["likely_goal"]),
        ("Supporting evidence", ", ".join(s["supporting_evidence"])),
        ("Confidence", s["confidence"]),
        ("Business impact", s["business_impact"]),
        ("Recommended action", s["recommended_action"]),
    ]})

    blocks.append({"type": "h2", "text": "2. Root Cause (most likely explanation)"})
    root = fp["root_cause"]
    blocks.append({"type": "p", "text": f"Confidence: {root['confidence']}. {root['explanation']}"})
    blocks.append({"type": "p", "text": "Supporting evidence: " +
                   (", ".join(root["supporting_evidence"]) or "none recorded")})
    blocks.append({"type": "p", "text": "Missing evidence: " +
                   (", ".join(root["missing_evidence"]) or "none recorded")})
    blocks.append({"type": "p", "text": "Actions: " +
                   (", ".join(root["actions"]) or "none derived")})

    blocks.append({"type": "h2", "text": "3. Business Impact"})
    blocks.append({"type": "p", "text": fp["business_impact"] or "Not assessed."})

    blocks.append({"type": "h2", "text": "4. Top Evidence"})
    table(["#", "Evidence", "Why it matters / what it proves", "Source"],
          [[i, e["evidence_id"], e["what_it_proves"], e["source"]]
           for i, e in enumerate(fp["top_evidence"], 1)] or [["-", "none", "none", "-"]])
    for item in fp.get("shared_evidence_explanations", []):
        blocks.append({"type": "p", "text":
                       f"Why these fired ({item['count']} evidence item(s)): {item['text']}"})

    t = fp["top_iocs"]
    blocks.append({"type": "h2", "text": "5. IOC Intelligence (priorities then top 10)"})
    blocks.append({"type": "p", "text": " ".join(f"{k}: {v}" for k, v in
                                                t["priority_counts"].items())})
    blocks.append({"type": "p", "text": f"{t['raw_ioc_total']:,} raw IOCs; "
                   f"{t['ranked_total']:,} ranked entities; top {len(t['displayed'])} shown."})
    table(["Indicator", "Type", "Priority", "Observations", "Evidence"],
          [[i["value"], i["type"], i["priority"], i["occurrences"],
            ", ".join(i["evidence"]) or "none"] for i in t["displayed"]] or
          [["-", "-", "-", "0", "none"]])
    blocks.append({"type": "p", "text": t["note"]})

    blocks.append({"type": "h2", "text": "6. Recommended Actions"})
    for a in fp["recommended_actions"]:
        blocks.append({"type": "bullet", "text": f"{a['category']}: {a['action']}"})

    blocks.append({"type": "h2", "text": f"7. Story Timeline (top {len(n['story'])})"})
    for step in n["story"]:
        blocks.append({"type": "bullet", "text":
                       f"{step['time']} {step['event']} — {step['why']} [{step['evidence']}]"})

    blocks.append({"type": "h2", "text": "8. Top Relationships"})
    table(["User", "Host", "Destination", "Communication", "Confidence", "Evidence"],
          [[r["user"], r["primary_host"], r["destination"], r["communication"],
            r["confidence"], r["evidence"]] for r in n["relationships"]] or
          [["-", "-", "-", "none", "-", "-"]])

    blocks.append({"type": "h2", "text": "9. Attack Chain"})
    for st in n["attack_chain"]["stages"]:
        blocks.append({"type": "bullet", "text":
                       f"{st['symbol']} {st['name']}: {st['status']} — {st['why']}"})
    table(["Technique", "Name", "Tactic", "Hits"],
          [[x["id"], x["name"], x["tactic"], x["count"]]
           for x in n["attack_chain"]["techniques"]] or [["-", "-", "-", "0"]])

    c = n["alert_clusters"]
    blocks.append({"type": "h2", "text": "10. Alert Clusters (deduplicated)"})
    blocks.append({"type": "p", "text": c["shared_explanation"]})
    table(["Alert family", "Alerts"],
          [[x["value"], x["occurrences"]] for x in c["alert_families"]] or [["-", "0"]])
    table(["Linked-alert family", "Linked alerts"],
          [[x["value"], x["occurrences"]] for x in c["linked_families"]] or [["-", "0"]])
    blocks.append({"type": "p", "text":
                   f"{c['linked_alert_count']:,} linked alerts grouped into "
                   f"{c['linked_family_total']:,} deterministic clusters "
                   f"({c['linked_clusters_shown']} shown)."})

    blocks.append({"type": "h2", "text": "11. Omission Accounting"})
    table(["Section", "Displayed", "Omitted", "Total", "Full data"],
          [[o["section"], o["displayed"], o["omitted"], o["total"], o["source"]]
           for o in n["omissions"]])
    blocks.append({"type": "p", "text": n["provenance"]["note"]})
    blocks.append({"type": "p", "text": over["scan_id"] + " · " + n["provenance"]["method"]})
    return blocks


def render_narrative_txt(n: Dict[str, Any]) -> str:
    """Bounded plain-text narrative (target: first 150-250 lines decision-ready)."""
    lines: List[str] = []
    div = "─" * 70

    def h2(t): lines.extend(["", f"{t[:70]:^70}", div])
    def h3(t): lines.extend(["", f"  {t}"])
    def para(t): lines.extend(textwrap.wrap(_s(t, 600), width=100,
                                            initial_indent="  ", subsequent_indent="  "))
    def kv(rows):
        for k, v in rows:
            lines.extend(textwrap.wrap(f"  {k}: {v}", width=100,
                                       initial_indent="  ", subsequent_indent="    "))
    def table(headers, rows):
        lines.extend(textwrap.wrap(" | ".join(_s(h, 60) for h in headers), width=100,
                                   initial_indent="    ", subsequent_indent="      "))
        for row in list(rows)[:MAX_TOP + 1]:
            lines.extend(textwrap.wrap(" | ".join(_s(c, 160) for c in row), width=100,
                                       initial_indent="    ", subsequent_indent="      "))

    _dispatch(narrative_blocks(n), h2=h2, h3=h3, para=para, table=table, kv=kv)
    lines += ["", div,
              "  Narrative view only. Complete data: " + n["generation"]["lossless_source"],
              div]
    return "\n".join(lines) + "\n"


def render_narrative_html(n: Dict[str, Any]) -> str:
    """Self-contained HTML: top-10 visible, full complement in a collapsed block."""
    scan = _s(n["overview"]["scan_id"])
    parts: List[str] = [
        "<!DOCTYPE html>", '<html lang="en">', "<head>", '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>CLUESTREAM narrative — {escape(scan)}</title>",
        f"<style>{_template('html_report.css')}</style>",
        "</head><body>",
        '<div class="shell"><nav class="side">',
        '<div class="logo">&gt;&gt; CLUESTREAM</div>',
        '<div class="tag">INVESTIGATION NARRATIVE</div>',
    ]
    blocks = narrative_blocks(n)
    titles = [b["text"] for b in blocks if b["type"] == "h2"]
    for i, title in enumerate(titles, 1):
        parts.append(f'<a class="nav" href="#s{i}">{escape(title[:38])}</a>')
    parts.append('<a class="nav" href="#sfull">Full complement (collapsed)</a>')
    parts += ["</nav><main class='main'>"]

    def h2(t):
        nonlocal _section_no
        _section_no += 1
        parts.append(f'<section class="card" id="s{_section_no}"><h2>{escape(t)}</h2>')
    def h3(t): parts.append(f"<h3>{escape(t)}</h3>")
    def para(t): parts.append(f"<p>{escape(_s(t, 600))}</p>")
    def kv(rows):
        parts.append("<table><tbody>")
        for k, v in rows:
            parts.append(f"<tr><th>{escape(str(k))}</th><td>{escape(_s(v, 600))}</td></tr>")
        parts.append("</tbody></table>")
    def table(headers, rows):
        parts.append("<div class='tablewrap'><table><thead><tr>")
        parts.extend(f"<th>{escape(str(h))}</th>" for h in headers)
        parts.append("</tr></thead><tbody>")
        for row in list(rows)[:MAX_TOP + 1]:
            parts.append("<tr>" + "".join(f"<td>{escape(_s(c, 300))}</td>" for c in row) + "</tr>")
        parts.append("</tbody></table></div>")
    _section_no = 0
    _dispatch(blocks, h2=h2, h3=h3, para=para, table=table, kv=kv)
    parts.append("</section>")

    parts += [
        '<details class="card" id="sfull"><summary>Full complement — collapsed by default</summary>',
        "<p>Only the top items are displayed above. The complete, uncompressed record is in "
        f"<code>{escape(n['generation']['lossless_source'])}</code> produced by the "
        "<code>full</code> profile. Nothing is silently discarded.</p>",
        "<table><thead><tr><th>Section</th><th>Shown</th><th>Omitted</th><th>Total</th></tr></thead><tbody>",
    ]
    for o in n["omissions"]:
        parts.append("<tr>" + "".join(
            f"<td>{escape(_s(v))}</td>" for v in
            (o["section"], o["displayed"], o["omitted"], o["total"])) + "</tr>")
    parts += ["</tbody></table></details>", "</main></div>", "</body></html>"]
    return "\n".join(parts)


def save_narrative_profile(n: Dict[str, Any], output_file: str, fmt: str) -> None:
    """Write a narrative artifact for one format (used by the five writers)."""
    import json as _json

    if fmt == "json":
        with _open_write(output_file) as f:
            _json.dump(n, f, indent=2, default=str)
    elif fmt == "txt":
        with _open_write(output_file) as f:
            f.write(render_narrative_txt(n))
    elif fmt == "html":
        with _open_write(output_file) as f:
            f.write(render_narrative_html(n))
    elif fmt == "pdf":
        _render_pdf_blocks(narrative_blocks(n), output_file,
                           _s(n["overview"]["scan_id"]))
    elif fmt == "docx":
        _render_docx_blocks(narrative_blocks(n), output_file)
    else:
        raise ValueError(f"unsupported narrative format: {fmt}")


def _render_pdf_blocks(blocks: List[Dict[str, Any]], output_file: str, scan_id: str) -> None:
    """Render narrative blocks through the existing offline fpdf2 dossier helpers."""
    from .pdf_report import (_Dossier, _CONTENT_W, _clip, _heading, _kv_table,
                             _para, _table, XPos, FPDF)
    from .report_data import render_blocks
    if XPos is None or FPDF is object:
        raise RuntimeError("PDF export needs fpdf2 (pip install fpdf2)")
    pdf = _Dossier(scan_id)
    pdf.add_page()

    def h1(t): _heading(pdf, t, 1)
    def h2(t): _heading(pdf, t, 2)
    def h3(t): _heading(pdf, t, 2)
    def para(t): _para(pdf, _clip(t, 600), size=8)
    def table(headers, rows):
        cols = max(1, len(headers))
        _table(pdf, [str(h) for h in headers],
               [[_clip(c, 60) for c in row] for row in list(rows)[:MAX_TOP + 1]],
               widths=[_CONTENT_W / cols] * cols, max_rows=MAX_TOP + 1)
    def kv(rows):
        _kv_table(pdf, [(str(k), _clip(v, 180)) for k, v in rows])

    render_blocks({"blocks": blocks}, h1=h1, h2=h2, h3=h3,
                  para=para, table=table, kv=kv)
    pdf.output(str(output_file))


def _render_docx_blocks(blocks: List[Dict[str, Any]], output_file: str) -> None:
    from docx import Document
    from .report_data import render_blocks
    from ._common import _xml_safe
    doc = Document()
    def h1(t): doc.add_heading(_xml_safe(t), level=0)
    def h2(t): doc.add_heading(_xml_safe(t), level=1)
    def h3(t): doc.add_heading(_xml_safe(t), level=2)
    def para(t): doc.add_paragraph(_xml_safe(t))
    def table(headers, rows):
        cols = max(1, len(headers))
        tbl = doc.add_table(rows=1, cols=cols)
        tbl.style = "Table Grid"
        for cell, text in zip(tbl.rows[0].cells, headers):
            cell.text = _xml_safe(text)
        for row in rows[:MAX_TOP + 1]:
            cells = tbl.add_row().cells
            for cell, text in zip(cells, list(row)[:cols]):
                cell.text = _xml_safe(text)
    def kv(rows):
        tbl = doc.add_table(rows=0, cols=2)
        tbl.style = "Table Grid"
        for k, v in rows:
            cells = tbl.add_row().cells
            cells[0].text = _xml_safe(k)
            cells[1].text = _xml_safe(v)
    render_blocks({"blocks": blocks}, h1=h1, h2=h2, h3=h3,
                  para=para, table=table, kv=kv)
    doc.save(output_file)


__all__ = ["MAX_TOP", "MAX_STORY", "build_narrative", "narrative_blocks",
           "render_narrative_txt", "render_narrative_html", "save_narrative_profile"]
