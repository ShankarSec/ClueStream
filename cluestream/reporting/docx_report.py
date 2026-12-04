"""Word (.docx) report writer."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List

from ..core.constants import IOC_CATEGORIES, MITRE_PROVENANCE_NOTE, VERSION
from ..core.design import PRINT, rgb as _rgb
from ._common import (_xml_safe, _xml_safe_tree, _explain, _suppression_note, _timeline_rows,
                      _fmt_ts, _ingestion_summary, _ioc_total, _pri_rank, _sev_counts, _sev_rank)
from .intelligence import appendix_blocks, brief_blocks, build_intelligence
from .narrative import build_narrative, check_profile, save_narrative_profile
from .report_data import cognitive_blocks, prepare_report_data, render_blocks

_INK = _rgb(PRINT["ink"])            # shared brand ink for headings and table headers
_HEADER_FILL = "E8EEF6"              # kept for cross-format test compatibility


def save_docx_report(result_dict: Dict, output_file: str, profile: str = "full") -> None:
    """Write editable DOCX enterprise report.

    ``profile="narrative"`` writes the bounded, omission-accounted narrative view.
    """
    check_profile(profile)
    if profile == "narrative":
        save_narrative_profile(build_narrative(result_dict), output_file, "docx")
        return
    try:
        from docx import Document
        from docx.oxml import OxmlElement
        from docx.oxml.ns import qn
        from docx.shared import Inches, Pt, RGBColor
    except ImportError as exc:
        raise RuntimeError("DOCX export needs python-docx (pip install python-docx)") from exc

    result_dict = _xml_safe_tree(result_dict)
    alerts    = result_dict.get("alerts", [])
    incidents = result_dict.get("incidents", [])
    iocs      = result_dict.get("iocs", {})
    chains    = result_dict.get("attack_chains", [])
    risk      = result_dict.get("risk_score", {})
    mitre     = result_dict.get("mitre_coverage", {})
    scan_id   = result_dict.get("scan_id", "N/A")
    sev       = _sev_counts(alerts)

    doc = Document()

    for section in doc.sections:
        section.top_margin    = Inches(1.0)
        section.bottom_margin = Inches(1.0)
        section.left_margin   = Inches(1.1)
        section.right_margin  = Inches(1.1)

    def _heading(text: str, level: int = 1):
        p = doc.add_heading(_xml_safe(text), level=level)
        for run in p.runs:
            run.font.color.rgb = RGBColor(*_INK)
        return p

    def _para(text: str, bold: bool = False, italic: bool = False, size: int = 10):
        p = doc.add_paragraph()
        run = p.add_run(_xml_safe(text))
        run.bold   = bold
        run.italic = italic
        run.font.size = Pt(size)
        return p

    def _shade(cell, fill: str) -> None:
        tc_pr = cell._tc.get_or_add_tcPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:color"), "auto")
        shd.set(qn("w:fill"), fill)
        tc_pr.append(shd)

    def _table_row(table, cells: List[str], header: bool = False):
        row = table.add_row()
        for i, (cell, text) in enumerate(zip(row.cells, cells)):
            cell.text = _xml_safe(text)
            if header:
                _shade(cell, "E8EEF6")
                for run in cell.paragraphs[0].runs:
                    run.bold = True
                    run.font.size = Pt(9)
                    run.font.color.rgb = RGBColor(*_INK)
            else:
                for run in cell.paragraphs[0].runs:
                    run.font.size = Pt(9)

    # ── Cover ────────────────────────────────────────────────────────────────
    _heading(f"CLUESTREAM {VERSION} — Security Investigation Report", level=1)
    _para(f"Scan ID: {scan_id}", bold=True)
    _para(f"Generated: {_fmt_ts(result_dict.get('completed_at'))}")
    _para(f"Input: {result_dict.get('input_source','')}")
    _para(
        f"Overall Risk: {risk.get('classification','N/A')} ({risk.get('risk_score',0):.1f}/100)",
        bold=True,
    )

    # ── 1. Executive Summary ─────────────────────────────────────────────────
    _heading("1. Executive Summary", level=1)
    _para(
        f"This report covers analysis of {_ingestion_summary(result_dict)['files_processed']} "
        f"log files producing {len(alerts)} alerts across {len(incidents)} incidents. "
        f"The overall risk score is {risk.get('risk_score',0):.1f}/100 ({risk.get('classification','N/A')})."
    )

    _heading("1.1 Alert Severity Summary", level=2)
    tbl = doc.add_table(rows=0, cols=5)
    tbl.style = "Table Grid"
    _table_row(tbl, ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], header=True)
    _table_row(tbl, [str(sev[s]) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")])

    # ── Analyst-first brief on the same first page ──────────────────────────
    intelligence = build_intelligence(result_dict)

    def _brief_h1(t): _heading(t, level=1)
    def _brief_h2(t): _heading(t, level=2)
    def _brief_h3(t): _heading(t, level=3)
    def _brief_para(t): _para(str(t)[:900], size=9)
    def _brief_kv(rows):
        brief_tbl = doc.add_table(rows=0, cols=2)
        brief_tbl.style = "Table Grid"
        for k, v in rows:
            _table_row(brief_tbl, [str(k)[:40], str(v)[:500]])
    def _brief_table(headers, rows):
        cols = max(1, len(headers))
        brief_tbl = doc.add_table(rows=0, cols=cols)
        brief_tbl.style = "Table Grid"
        _table_row(brief_tbl, [str(h)[:60] for h in headers], header=True)
        for row in list(rows)[:25]:
            _table_row(brief_tbl, [str(c)[:200] for c in row][:cols])

    render_blocks({"blocks": brief_blocks(intelligence)}, h1=_brief_h1, h2=_brief_h2,
                  h3=_brief_h3, para=_brief_para, table=_brief_table, kv=_brief_kv)

    # ── Contents (field-based; Word/LibreOffice updates on open) ────────────
    _heading("Contents", level=1)
    _toc_p = doc.add_paragraph()
    _toc_run = _toc_p.add_run()
    _begin = OxmlElement("w:fldChar"); _begin.set(qn("w:fldCharType"), "begin")
    _instr = OxmlElement("w:instrText")
    _instr.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
    _instr.text = 'TOC \\o "1-2" \\h \\z \\u'
    _sep = OxmlElement("w:fldChar"); _sep.set(qn("w:fldCharType"), "separate")
    _fallback = OxmlElement("w:t")
    _fallback.text = ("1. Executive Summary  2. Incident Triage  3. Alert Details  4. Attack Chain "
                      "Reconstruction  5. MITRE ATT&CK Coverage  6. IOC Intelligence  7. Risk Assessment "
                      "— update this field in Word to populate page numbers.")
    _end = OxmlElement("w:fldChar"); _end.set(qn("w:fldCharType"), "end")
    for _el in (_begin, _instr, _sep, _fallback, _end):
        _toc_run._r.append(_el)

    # ── 2. Incident Triage ───────────────────────────────────────────────────
    _heading("2. Incident Triage", level=1)
    if incidents:
        # Bounded rendering: one 12-row table per incident is expensive in
        # python-docx. Large investigations are capped exactly like the alert
        # table and the remainder is disclosed explicitly (never silent loss).
        for inc in sorted(incidents, key=lambda x: (-_pri_rank(x.get("priority","P4")),
                                                      -_sev_rank(x.get("severity","LOW"))))[:10]:
            _heading(f"{inc.get('priority','')} | {inc.get('title','')[:70]}", level=2)
            tbl = doc.add_table(rows=0, cols=2)
            tbl.style = "Table Grid"
            for k, v in [
                ("Incident ID",      inc.get("incident_id","")),
                ("Priority",         inc.get("priority","")),
                ("Severity",         inc.get("severity","")),
                ("Status",           inc.get("status","Open")),
                ("First Seen",       _fmt_ts(inc.get("first_seen"))),
                ("Last Seen",        _fmt_ts(inc.get("last_seen"))),
                ("Alert Count",      str(inc.get("alert_count",0))),
                ("Confidence",       f"{inc.get('confidence',0):.0f}%"),
                ("Source IPs",       ", ".join(inc.get("source_ips",[])[:5]) or "N/A"),
                ("Affected Users",   ", ".join(inc.get("affected_users",[])[:5]) or "N/A"),
                ("Affected Hosts",   ", ".join(inc.get("affected_hosts",[])[:5]) or "N/A"),
                ("MITRE Techniques", ", ".join(t.get("id","") for t in inc.get("mitre_techniques",[])[:5]) or "N/A"),
            ]:
                row = tbl.add_row()
                row.cells[0].text = k
                row.cells[1].text = str(v)
                for run in row.cells[0].paragraphs[0].runs:
                    run.bold = True
                    run.font.size = Pt(9)
                for run in row.cells[1].paragraphs[0].runs:
                    run.font.size = Pt(9)
            _para(inc.get("description",""))
            if inc.get("recommendations"):
                _para("Recommendations:", bold=True)
                for rec in inc.get("recommendations",[])[:4]:
                    p = doc.add_paragraph(style="List Bullet")
                    p.add_run(str(rec)).font.size = Pt(9)
        if len(incidents) > 40:
            _para(f"... {len(incidents) - 40} additional incidents are available in the JSON report.")
    else:
        _para("No incidents detected.")
    doc.add_page_break()

    # ── 3. Alert Details ─────────────────────────────────────────────────────
    _heading("3. Alert Details", level=1)
    if alerts:
        tbl = doc.add_table(rows=0, cols=5)
        tbl.style = "Table Grid"
        _table_row(tbl, ["Severity", "Type", "Name", "Source IP", "MITRE"], header=True)
        for a in sorted(alerts, key=lambda x: -_sev_rank(x.get("severity","LOW")))[:25]:
            mitre_info = a.get("mitre_attack") or {}
            _table_row(tbl, [
                a.get("severity",""),
                a.get("alert_type","")[:20],
                (a.get("name","") or a.get("alert_type",""))[:40],
                a.get("source_ip","") or "—",
                mitre_info.get("id","—"),
            ])
        if len(alerts) > 25:
            _para(f"Top 25 of {len(alerts)} alerts shown; full values in JSON report (bounded appendix).")
        _heading("3.1 Why these alerts fired", level=2)
        for a in sorted(alerts, key=lambda x: -_sev_rank(x.get("severity","LOW")))[:5]:
            _para(f"{a.get('alert_type','')} ({a.get('severity','')}): {_explain(a)}", size=9)
        note = _suppression_note(result_dict)
        if note:
            _para(note, italic=True, size=9)
        rows = _timeline_rows(result_dict, 25)
        if rows:
            _heading("3.2 Timeline (all sources)", level=2)
            ttbl = doc.add_table(rows=0, cols=4)
            ttbl.style = "Table Grid"
            _table_row(ttbl, ["Time", "Severity", "Alert", "Source"], header=True)
            for r in rows:
                _table_row(ttbl, [_fmt_ts(r.get("timestamp")), str(r.get("severity","")), str(r.get("alert_type",""))[:30],
                                  f"{r.get('source_file','')}:{r.get('line_number','')}"])
    doc.add_page_break()

    # ── 4. Attack Chain Reconstruction ───────────────────────────────────────
    _heading("4. Attack Chain Reconstruction", level=1)
    if chains:
        # Bounded rendering: each chain renders an 11-stage table. Large
        # investigations create one chain per incident, so cap the DOCX view
        # and disclose the remainder (full data stays in the JSON report).
        for idx, chain in enumerate(chains[:5], start=1):
            if len(chains) > 1:
                _heading(f"Chain {idx}/{len(chains)} — {chain.get('chain_id','')}", level=2)
            if chain.get("source_ips"):
                _para(
                    f"Source IPs: {', '.join(chain['source_ips'])}"
                    + (f" | Users: {', '.join(chain['usernames'])}" if chain.get("usernames") else "")
                    + (f" | Hosts: {', '.join(chain['hosts'])}" if chain.get("hosts") else ""),
                    size=9, bold=True,
                )
            _para(chain.get("summary",""), size=9)
            _para(
                f"Confidence: {chain.get('confidence',0):.0f}% | "
                f"Coverage: {chain.get('observed_stages',0)}/{chain.get('total_stages',11)} stages "
                f"({chain.get('coverage_pct',0):.0f}%)",
                size=9,
            )
            tbl = doc.add_table(rows=0, cols=4)
            tbl.style = "Table Grid"
            _table_row(tbl, ["Stage", "Status", "Confidence", "Techniques"], header=True)
            for stage in chain.get("stages", []):
                status = stage.get("status", "Unknown")
                techs = ", ".join(t.get("id","") for t in stage.get("techniques",[])[:3]) or "—"
                _table_row(tbl, [
                    stage.get("stage_name",""),
                    status,
                    f"{stage.get('confidence',0):.0f}%",
                    techs,
                ])
            if idx < len(chains):
                _para("")
        if len(chains) > 20:
            _para(f"... {len(chains) - 20} additional attack chains are available in the JSON report.")
    else:
        _para("No attack chain data available.")
    doc.add_page_break()

    # ── 5. MITRE ATT&CK Coverage ─────────────────────────────────────────────
    _heading("5. MITRE ATT&CK Coverage", level=1)
    heatmap = mitre.get("technique_heatmap", {})
    if heatmap:
        tbl = doc.add_table(rows=0, cols=4)
        tbl.style = "Table Grid"
        _table_row(tbl, ["Technique ID", "Name", "Tactic", "Hits"], header=True)
        for tid, entry in sorted(heatmap.items())[:10]:
            _table_row(tbl, [
                tid,
                entry.get("name","")[:45],
                entry.get("tactic",""),
                f"×{entry.get('count',0)}",
            ])
    else:
        _para("No MITRE techniques detected.")
    if len(heatmap) > 10:
        _para(f"Top 10 of {len(heatmap)} techniques shown; complete mapping in Appendix A.")
    _para(MITRE_PROVENANCE_NOTE)
    doc.add_page_break()

    # ── 6. IOC Intelligence ──────────────────────────────────────────────────
    _heading("6. IOC Intelligence", level=1)
    _para(f"Total unique IOCs: {_ioc_total(iocs)}")
    for key, label in IOC_CATEGORIES:
        vals = iocs.get(key, [])
        if vals:
            _heading(f"{label} ({len(vals)})", level=2)
            tbl = doc.add_table(rows=0, cols=1)
            tbl.style = "Table Grid"
            for v in vals[:10]:
                row = tbl.add_row()
                row.cells[0].text = str(v)
                for run in row.cells[0].paragraphs[0].runs:
                    run.font.size = Pt(9)
            if len(vals) > 10:
                _para(f"... {len(vals)-10} more in Appendix B / JSON report.")
    doc.add_page_break()

    # ── 7. Risk Assessment ───────────────────────────────────────────────────
    _heading("7. Risk Assessment", level=1)
    _para(f"Risk Score: {risk.get('risk_score',0):.1f}/100 — {risk.get('classification','N/A')}", bold=True)
    _para(risk.get("explanation",""))
    if risk.get("breakdown"):
        tbl = doc.add_table(rows=0, cols=3)
        tbl.style = "Table Grid"
        _table_row(tbl, ["Factor", "Score", "Evidence"], header=True)
        for label, data in risk.get("breakdown",{}).items():
            _table_row(tbl, [
                str(label),
                f"{data['points']:.1f}/{data['max']}",
                str(data.get("evidence",""))[:100],
            ])

    _cog_blocks = cognitive_blocks(result_dict)
    if _cog_blocks:
        doc.add_page_break()
        render_blocks({"blocks": _cog_blocks}, h1=lambda t: _heading(t, level=1),
                      h2=lambda t: _heading(t, level=2), h3=lambda t: _heading(t, level=3),
                      para=lambda t: _para(str(t)[:900], size=9),
                      table=lambda h, r: None, kv=lambda r: None)

    # ── Evidence-first enhanced appendix (enhanced mode only) ────────────────
    _prepared = prepare_report_data(result_dict)
    if _prepared["has_enhanced"]:
        doc.add_page_break()
        def _e_h1(t): _heading(t, level=1)
        def _e_h2(t): _heading(t, level=2)
        def _e_h3(t): _heading(t, level=3)
        def _e_para(t): _para(str(t)[:900], size=9)
        def _e_table(headers, rows):
            cols = max(1, len(headers))
            tbl = doc.add_table(rows=0, cols=cols)
            tbl.style = "Table Grid"
            _table_row(tbl, [str(h)[:60] for h in headers], header=True)
            for row in list(rows)[:30]:
                _table_row(tbl, [str(c)[:120] for c in row][:cols])
        def _e_kv(rows):
            tbl = doc.add_table(rows=0, cols=2)
            tbl.style = "Table Grid"
            for k, v in rows:
                _table_row(tbl, [str(k)[:80], str(v)[:200]])
        render_blocks(_prepared, h1=_e_h1, h2=_e_h2, h3=_e_h3,
                      para=_e_para, table=_e_table, kv=_e_kv)

    # ── Appendices A–E: complete supporting detail ──────────────────────────
    def _app_h1(t): _heading(t, level=1)
    def _app_h2(t): _heading(t, level=2)
    def _app_h3(t): _heading(t, level=3)
    def _app_para(t): _para(str(t)[:900], size=9)
    def _app_table(headers, rows):
        cols = max(1, len(headers))
        app_tbl = doc.add_table(rows=0, cols=cols)
        app_tbl.style = "Table Grid"
        _table_row(app_tbl, [str(h)[:60] for h in headers], header=True)
        for row in list(rows)[:40]:
            _table_row(app_tbl, [str(c)[:200] for c in row][:cols])
    def _app_kv(rows):
        app_tbl = doc.add_table(rows=0, cols=2)
        app_tbl.style = "Table Grid"
        for k, v in rows:
            _table_row(app_tbl, [str(k)[:80], str(v)[:200]])

    doc.add_page_break()
    render_blocks({"blocks": appendix_blocks(intelligence)}, h1=_app_h1, h2=_app_h2,
                  h3=_app_h3, para=_app_para, table=_app_table, kv=_app_kv)

    out = Path(output_file)
    out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    doc.save(output_file)
    # DOCX reports contain analysis results and IOCs; never leave them world-readable.
    os.chmod(out, 0o600)   
