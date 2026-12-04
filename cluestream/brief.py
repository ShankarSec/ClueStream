"""Human-readable one-look incident brief (PDF / DOCX).

The full dossier writers aim for completeness; this module aims for *reading*.
It converts a canonical report into a short, ordered brief with clean typography,
wrapped full-length text (never a clipped table cell), explicit spacing and a
predictable page rhythm. Every field comes from the supplied report.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .core.constants import PRODUCT, VERSION

__all__ = ["build_brief", "save_brief_pdf", "save_brief_docx"]

ASSETS = Path(__file__).resolve().parent / "assets"
BANNER = Path(__file__).resolve().parent / "web" / "static" / "banner.png"


def _arr(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _obj(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any, default: str = "Not recorded") -> str:
    if value is None:
        return default
    if isinstance(value, (list, tuple)):
        value = ", ".join(str(v) for v in value)
    elif isinstance(value, dict):
        value = value.get("name") or value.get("id") or str(value)
    s = str(value).strip()
    return s if s else default


def build_brief(report: Dict[str, Any]) -> Dict[str, Any]:
    """Derive an ordered, complete-but-readable brief from a canonical report."""
    if not isinstance(report, dict):
        raise ValueError("brief input must be a canonical report JSON object")

    summary = _obj(report.get("summary"))
    metrics = _obj(report.get("metrics"))
    risk = _obj(report.get("risk_score"))
    alerts = [a for a in _arr(report.get("alerts")) if isinstance(a, dict)]
    incidents = [i for i in _arr(report.get("incidents")) if isinstance(i, dict)]
    chains = [c for c in _arr(report.get("attack_chains")) if isinstance(c, dict)]
    coverage = _obj(report.get("mitre_coverage"))
    heatmap = _obj(coverage.get("technique_heatmap"))
    iocs = _obj(report.get("iocs"))
    details = [d for d in _obj(iocs.get("ioc_details")).values() if isinstance(d, dict)]

    glance: List[Tuple[str, str]] = [
        ("Analysis status", _text(summary.get("analysis_status"))),
        ("Overall risk", _text(summary.get("overall_risk") or risk.get("classification"))),
        ("Risk score", _text(risk.get("risk_score"), "—") + " / " +
         _text(risk.get("max_score"), "100")),
        ("Alerts", str(len(alerts))),
        ("Incidents", str(len(incidents))),
        ("Attack chains", str(len(chains))),
        ("MITRE techniques", str(summary.get("mitre_technique_count") or len(heatmap))),
        ("IOCs", str(summary.get("ioc_count") or iocs.get("unique_total") or len(details))),
        ("Parsed events", str(metrics.get("parsed_events") or summary.get("parsed_events") or 0)),
        ("Scan ID", _text(report.get("scan_id"))),
    ]

    happened: List[Tuple[str, str]] = []
    for inc in incidents[:8]:
        title = _text(inc.get("title") or inc.get("name"))
        narrative = _text(inc.get("summary") or inc.get("description"),
                          "No narrative was recorded for this incident.")
        hosts = ", ".join(str(x) for x in _arr(inc.get("affected_hosts")))
        users = ", ".join(str(x) for x in _arr(inc.get("affected_users")))
        context = f"Affected hosts: {hosts or 'none recorded'}. Affected users: {users or 'none recorded'}."
        happened.append((title, narrative + "\n" + context))
    if not happened:
        for alert in alerts[:6]:
            happened.append((_text(alert.get("name") or alert.get("alert_type")),
                             _text(alert.get("description") or alert.get("rationale"))))

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    ranked = sorted(
        alerts,
        key=lambda a: (severity_order.get(str(a.get("severity", "")).upper(), 9),
                       -float(a.get("confidence") or 0)),
    )
    findings: List[Dict[str, Any]] = []
    for alert in ranked[:12]:
        evidence_lines: List[str] = []
        for item in _arr(alert.get("evidence"))[:4]:
            if isinstance(item, dict):
                raw = _text(item.get("raw_line") or item.get("raw"), "")
            else:
                raw = str(item)
            if raw:
                evidence_lines.append(raw)
        findings.append({
            "title": _text(alert.get("name") or alert.get("alert_type")),
            "type": _text(alert.get("alert_type")),
            "severity": _text(alert.get("severity"), "UNKNOWN"),
            "confidence": _text(alert.get("confidence"), "—"),
            "what": _text(alert.get("description") or alert.get("rationale")),
            "why": _text(alert.get("rationale"), "No detection rationale was recorded."),
            "action": _text(alert.get("recommendation"), "No recommendation was recorded."),
            "evidence": evidence_lines,
        })

    techniques: List[Tuple[str, str, str, str]] = []
    for entry in heatmap.values():
        if not isinstance(entry, dict):
            continue
        techniques.append((
            _text(entry.get("id")),
            _text(entry.get("name")),
            _text(entry.get("tactic")),
            str(entry.get("count") or 1),
        ))
    techniques.sort(key=lambda r: (-int(r[3]) if r[3].isdigit() else 0, r[0]))

    indicator_rows: List[Tuple[str, str, str]] = []
    for detail in sorted(
        details,
        key=lambda d: (not bool(d.get("alert_linked")),
                       -(int(d.get("occurrences") or 0))),
    )[:60]:
        indicator_rows.append((
            _text(detail.get("type")),
            _text(detail.get("value")),
            "Yes" if detail.get("alert_linked") else "No",
        ))

    chain_rows: List[Tuple[str, str, str]] = []
    for chain in chains[:8]:
        stages = ", ".join(str(s) for s in _arr(chain.get("observed_stages")))
        chain_rows.append((
            _text(chain.get("chain_id") or chain.get("id")),
            _text(chain.get("summary") or chain.get("title") or chain.get("chain_type")),
            stages or "No stages recorded",
        ))

    steps: List[str] = []
    for finding in findings[:6]:
        action = finding["action"]
        if action != "No recommendation was recorded." and action not in steps:
            steps.append(action)
    if not steps:
        steps.append("Validate each finding against the original evidence before taking action.")
    steps.append("Re-check the SHA-256 manifest and run `cluestream audit` before sharing.")
    steps.append("Run `cluestream coverage` to identify detection gaps; absence of an alert is not proof of safety.")

    sources = [f.get("filename") or f.get("source_file") for f in
               _arr(_obj(report.get("evidence")).get("files")) if isinstance(f, dict)]
    evidence_note = (
        "Source files are recorded in a SHA-256 manifest. Hashes support byte-level integrity "
        "re-checking; they are not a digital signature or proof of authorship."
    )

    return {
        "product": PRODUCT,
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "scan_id": _text(report.get("scan_id")),
        "glance": glance,
        "happened": happened,
        "findings": findings,
        "techniques": techniques,
        "indicators": indicator_rows,
        "chains": chain_rows,
        "next_steps": steps,
        "sources": [str(s) for s in sources if s],
        "evidence_note": evidence_note,
    }


# ── PDF ───────────────────────────────────────────────────────────────────────

def save_brief_pdf(brief: Dict[str, Any], output_path: str) -> None:
    """Write a clean A4 PDF brief with fully wrapped, readable text."""
    try:
        from fpdf import FPDF
        from fpdf.enums import XPos, YPos
    except ImportError as exc:  # pragma: no cover - declared dependency
        raise RuntimeError("PDF brief needs fpdf2") from exc

    from .reporting.pdf_report import _visible

    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(True, margin=18)
    pdf.set_margins(16, 16, 16)
    pdf.scan_id = brief["scan_id"]
    regular = ASSETS / "DejaVuSans.ttf"
    bold = ASSETS / "DejaVuSans-Bold.ttf"
    pdf.add_font("DejaVu", "", str(regular))
    pdf.add_font("DejaVu", "B", str(bold))

    def safe(value: Any) -> str:
        return _visible(_text(value, ""))

    def footer() -> None:
        pdf.set_y(-13)
        pdf.set_font("DejaVu", "", 7)
        pdf.set_text_color(120, 140, 155)
        pdf.cell(0, 5, f"CLUESTREAM BRIEF · {pdf.scan_id} · Page {pdf.page_no()}",
                 align="C", new_x="LMARGIN", new_y="NEXT")

    def heading(title: str) -> None:
        if pdf.get_y() > 240:
            pdf.add_page()
        pdf.set_font("DejaVu", "B", 11.5)
        pdf.set_text_color(13, 43, 69)
        pdf.multi_cell(0, 6, safe(title).upper(),
                       new_x="LMARGIN", new_y="NEXT")
        pdf.set_draw_color(18, 169, 190)
        pdf.set_line_width(0.7)
        pdf.line(pdf.get_x(), pdf.get_y(), pdf.get_x() + 22, pdf.get_y())
        pdf.ln(3)

    def body(value: str, size: float = 9.2, indent: float = 0.0) -> None:
        pdf.set_font("DejaVu", "", size)
        pdf.set_text_color(35, 60, 80)
        if indent:
            pdf.set_x(pdf.l_margin + indent)
        pdf.multi_cell(pdf.w - pdf.l_margin - pdf.r_margin - indent, 4.6,
                       safe(value), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1.2)

    def table(headers: List[str], rows: List[Tuple[str, ...]], widths: List[float],
              size: float = 8.2) -> None:
        usable = pdf.w - pdf.l_margin - pdf.r_margin
        scale = usable / float(sum(widths))
        widths = [w * scale for w in widths]
        line_h = 4.2

        def header() -> None:
            pdf.set_font("DejaVu", "B", size)
            pdf.set_fill_color(13, 43, 69)
            pdf.set_text_color(255, 255, 255)
            for text, width in zip(headers, widths):
                pdf.cell(width, 7, safe(text), border=0, fill=True)
            pdf.ln(7)
            pdf.set_text_color(35, 60, 80)

        pdf.set_draw_color(205, 218, 230)
        pdf.set_line_width(0.2)
        if pdf.get_y() > 225:
            pdf.add_page()
        header()
        pdf.set_font("DejaVu", "", size)
        for row in rows:
            cells = [safe(c) for c in row]
            line_counts = [
                len(pdf.multi_cell(width, line_h, cell, dry_run=True,
                                   output="LINES")) for cell, width in zip(cells, widths)
            ]
            row_h = max(1, max(line_counts)) * line_h + 2
            if pdf.get_y() + row_h > pdf.h - 18:
                pdf.add_page()
                header()
                pdf.set_font("DejaVu", "", size)
            x0, y0 = pdf.get_x(), pdf.get_y()
            for cell, width in zip(cells, widths):
                pdf.multi_cell(width, line_h, cell, border=1,
                               new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.set_xy(x0, y0 + row_h)
        pdf.ln(3)

    pdf.add_page()
    # Header band
    pdf.set_fill_color(13, 43, 69)
    pdf.rect(pdf.l_margin, pdf.t_margin, pdf.w - pdf.l_margin - pdf.r_margin,
             26, style="F")
    pdf.set_xy(pdf.l_margin + 4, pdf.t_margin + 4)
    pdf.set_font("DejaVu", "B", 18)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(0, 9, "INCIDENT BRIEF", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("DejaVu", "", 8.5)
    pdf.cell(0, 5, f"{brief['product']} v{brief['version']} · Scan {brief['scan_id']} · {brief['generated_at']}",
             new_x="LMARGIN", new_y="NEXT")
    pdf.set_y(pdf.t_margin + 30)

    if BANNER.is_file():
        pdf.image(str(BANNER), x=(pdf.w - 56) / 2, y=pdf.get_y() + 1, w=56)
        pdf.ln(35)

    heading("At a glance")
    table(["Field", "Value"], brief["glance"], [42, 118])

    heading("What happened")
    for idx, (title, narrative) in enumerate(brief["happened"] or [], start=1):
        pdf.set_font("DejaVu", "B", 9.4)
        pdf.set_text_color(13, 43, 69)
        pdf.multi_cell(0, 5, f"{idx}. {safe(title)}", new_x="LMARGIN", new_y="NEXT")
        body(narrative, 9.0, indent=5)

    heading("Key findings")
    for idx, finding in enumerate(brief["findings"] or [], start=1):
        if pdf.get_y() > 225:
            pdf.add_page()
        pdf.set_fill_color(240, 247, 250)
        pdf.set_font("DejaVu", "B", 9.4)
        pdf.set_text_color(13, 43, 69)
        pdf.multi_cell(0, 5, f"{idx}. {safe(finding['title'])} "
                             f"[{safe(finding['severity'])} · {safe(finding['confidence'])} confidence]",
                       fill=True, new_x="LMARGIN", new_y="NEXT")
        body("What: " + finding["what"], 8.8, indent=3)
        body("Why: " + finding["why"], 8.8, indent=3)
        body("Action: " + finding["action"], 8.8, indent=3)
        if finding["evidence"]:
            body("Evidence: " + " | ".join(finding["evidence"]), 8.2, indent=3)
        pdf.ln(1.5)

    heading("MITRE ATT&CK coverage")
    table(["ID", "Technique", "Tactic", "Count"],
          brief["techniques"] or [("—", "No technique mapping recorded", "—", "—")],
          [18, 74, 52, 16])

    heading("Indicators of compromise")
    table(["Type", "Indicator", "Alert-linked"],
          brief["indicators"] or [("—", "No indicators extracted", "—")],
          [28, 130, 32])

    if brief["chains"]:
        heading("Attack chains")
        table(["Chain", "Modelled sequence", "Observed stages"],
              brief["chains"], [34, 78, 78])

    heading("Recommended next steps")
    for idx, step in enumerate(brief["next_steps"] or [], start=1):
        body(f"{idx}. {step}", 9.0)

    heading("Evidence & integrity")
    body(brief["evidence_note"], 8.8)
    if brief["sources"]:
        body("Sources: " + "; ".join(brief["sources"]), 8.4)

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    pdf.output(str(output_path))


# ── DOCX ──────────────────────────────────────────────────────────────────────

def save_brief_docx(brief: Dict[str, Any], output_path: str) -> None:
    """Write an editable DOCX brief with the same content and spacing rules."""
    try:
        from docx import Document
        from docx.enum.text import WD_ALIGN_PARAGRAPH
        from docx.shared import Inches, Pt, RGBColor
    except ImportError as exc:  # pragma: no cover - declared dependency
        raise RuntimeError("DOCX brief needs python-docx") from exc

    from .reporting.docx_report import _xml_safe

    doc = Document()
    for section in doc.sections:
        section.top_margin = Inches(0.8)
        section.bottom_margin = Inches(0.8)
        section.left_margin = Inches(0.85)
        section.right_margin = Inches(0.85)
    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(9.5)

    def para(value: str, size: float = 9.5, bold: bool = False, color=None):
        p = doc.add_paragraph()
        run = p.add_run(_xml_safe(str(value)))
        run.bold = bold
        run.font.size = Pt(size)
        if color:
            run.font.color.rgb = RGBColor(*color)
        p.paragraph_format.space_after = Pt(4)
        return p

    INK = (13, 43, 69)
    CYAN = (18, 145, 166)

    def heading(title: str):
        p = doc.add_heading(_xml_safe(title.upper()), level=1)
        for run in p.runs:
            run.font.color.rgb = RGBColor(*INK)
            run.font.size = Pt(12)
        p.paragraph_format.space_before = Pt(10)
        p.paragraph_format.space_after = Pt(4)

    def table(headers: List[str], rows: List[Tuple[str, ...]], widths: List[float]):
        t = doc.add_table(rows=1, cols=len(headers))
        t.style = "Table Grid"
        t.autofit = False
        for cell, header in zip(t.rows[0].cells, headers):
            cell.text = _xml_safe(str(header))
            for run in cell.paragraphs[0].runs:
                run.bold = True
                run.font.size = Pt(8.5)
                run.font.color.rgb = RGBColor(*INK)
        for row in rows:
            cells = t.add_row().cells
            for cell, value in zip(cells, row):
                cell.text = _xml_safe(_text(value, ""))
                for p in cell.paragraphs:
                    p.paragraph_format.space_after = Pt(1)
                    for run in p.runs:
                        run.font.size = Pt(8.2)
        for row in t.rows:
            for cell, width in zip(row.cells, widths):
                cell.width = Inches(width)
        doc.add_paragraph()

    if BANNER.is_file():
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.add_run().add_picture(str(BANNER), width=Inches(2.4))
    title = doc.add_heading(_xml_safe("INCIDENT BRIEF"), level=0)
    for run in title.runs:
        run.font.color.rgb = RGBColor(*INK)
    para(f"{brief['product']} v{brief['version']} · Scan {brief['scan_id']} · {brief['generated_at']}",
         8.5, color=CYAN)

    heading("At a glance")
    table(["Field", "Value"], brief["glance"], [1.7, 4.8])

    heading("What happened")
    for idx, (name, narrative) in enumerate(brief["happened"] or [], start=1):
        para(f"{idx}. {name}", 9.8, bold=True, color=INK)
        para(narrative, 9.2)

    heading("Key findings")
    for idx, finding in enumerate(brief["findings"] or [], start=1):
        para(f"{idx}. {finding['title']} [{finding['severity']} · "
             f"{finding['confidence']} confidence]", 9.8, bold=True, color=INK)
        para("What: " + finding["what"], 9.0)
        para("Why: " + finding["why"], 9.0)
        para("Action: " + finding["action"], 9.0)
        if finding["evidence"]:
            para("Evidence: " + " | ".join(finding["evidence"]), 8.6)

    heading("MITRE ATT&CK coverage")
    table(["ID", "Technique", "Tactic", "Count"],
          brief["techniques"] or [("—", "No technique mapping recorded", "—", "—")],
          [0.8, 2.8, 2.0, 0.6])

    heading("Indicators of compromise")
    table(["Type", "Indicator", "Alert-linked"],
          brief["indicators"] or [("—", "No indicators extracted", "—")],
          [1.0, 4.5, 1.0])

    if brief["chains"]:
        heading("Attack chains")
        table(["Chain", "Modelled sequence", "Observed stages"],
              brief["chains"], [1.4, 2.6, 2.6])

    heading("Recommended next steps")
    for idx, step in enumerate(brief["next_steps"] or [], start=1):
        para(f"{idx}. {step}", 9.2)

    heading("Evidence & integrity")
    para(brief["evidence_note"], 9.0)
    if brief["sources"]:
        para("Sources: " + "; ".join(brief["sources"]), 8.6)

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(output_path))
