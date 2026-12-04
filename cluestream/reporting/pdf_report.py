"""
PDF report writer — native fpdf2 renderer with embedded bundled DejaVu fonts.

v4.0.0: WeasyPrint (and its Pango/GTK native-library requirement) has been removed.
The PDF dossier is now produced by fpdf2, a lightweight pure-Python renderer, using
the same bundled DejaVu Sans TTF files as the HTML/DOCX reports. No HTML engine,
native libraries, or external services are involved — the renderer is fully offline.

The document structure, sections and wording mirror the HTML/TXT/DOCX reports.
"""
from __future__ import annotations

import atexit
import math
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple

try:
    from fpdf import FPDF
    from fpdf.enums import XPos, YPos
except ImportError:  # pragma: no cover - optional when PDF export is unused
    FPDF = object  # type: ignore[assignment,misc]
    XPos = None    # type: ignore[assignment]
    YPos = None    # type: ignore[assignment]

from ..core.constants import IOC_CATEGORIES, VERSION, SEVERITY_COLORS
from ..core.design import PRINT, rgb as _rgb
from ._common import (
    _explain, _fmt_ts, _ingestion_summary, _ioc_provenance_rows, _ioc_total,
    _pri_rank, _priority_counts, _sev_counts, _sev_rank, _short_source,
    _suppression_note, _timeline_rows,
)
from .intelligence import appendix_blocks, brief_blocks, build_intelligence
from .narrative import build_narrative, check_profile, save_narrative_profile
from .report_data import cognitive_blocks, prepare_report_data, render_blocks

# ── Layout constants (mm, A4 portrait) ──────────────────────────────────────
_PAGE_W = 210.0
_MARGIN = 16.0
_CONTENT_W = _PAGE_W - 2 * _MARGIN
_LINE_H = 5.0
_DARK = _rgb(PRINT["ink"])
_GREY = _rgb(PRINT["muted-ink"])
_LIGHT = _rgb(PRINT["header-fill"])

# Shared severity palette (single source of truth in core/constants.py).
_SEV_RGB = {sev: _rgb(color) for sev, color in SEVERITY_COLORS.items()
            if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}


def _pdf_font_css() -> str:
    """Backward-compatible stub: the fpdf2 renderer does not use CSS, but the
    public helper name is retained for callers importing it from reporter.py."""
    return ""


_FONT_COVERAGE = None


def _supported_codepoints():
    """Codepoints present in the embedded DejaVu font (cached, offline)."""
    global _FONT_COVERAGE
    if _FONT_COVERAGE is None:
        points = set()
        try:
            from fontTools.ttLib import TTFont  # declared runtime dependency
            font = Path(__file__).resolve().parent.parent / "assets" / "DejaVuSans.ttf"
            tt = TTFont(str(font))
            for table in tt["cmap"].tables:
                points.update(table.cmap.keys())
            tt.close()
        except Exception:
            # Conservative fallback if fontTools is unavailable: ASCII only.
            points = set(range(0x20, 0x7F))
        _FONT_COVERAGE = points
    return _FONT_COVERAGE


def _visible(text: str) -> str:
    """Replace glyphs the embedded font cannot draw with a visible U+ escape.

    AUD-PDF-03: silently dropped characters (e.g. emoji in a username) lose
    evidence. Emitting '\\U+1F510' keeps the code point readable in the PDF and
    in pdftotext output instead of a blank box.
    """
    supported = _supported_codepoints()
    out = []
    for ch in text:
        cp = ord(ch)
        if ch in ("\n", "\r", "\t") or cp in supported:
            out.append(ch)
        else:
            out.append(f"\\U+{cp:04X}")
    return "".join(out)


def _s(value: Any, default: str = "—") -> str:
    """Coerce any value to safe, single-line-ish PDF text (never 'None', never U+FFFD)."""
    if value is None:
        return default
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return default
    if isinstance(value, bool):
        return "Yes" if value else "No"
    text = str(value)
    if not text.strip():
        return default
    # Normalise glyphs that pdftotext cannot round-trip and strip C0 controls.
    text = text.replace("\ufffd", "?").replace("\u2013", "-").replace("\u2014", "-")
    text = text.replace("\u2192", "->").replace("\u00d7", "x")
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)
    return _visible(text)


def _clip(text: Any, limit: int = 400) -> str:
    t = _s(text)
    return t if len(t) <= limit else t[: limit - 1] + "…"


def _soft_wrap(text: Any, threshold: int = 20) -> str:
    """Break long unbroken path/URL tokens for readability.

    AUD-PDF-04: fpdf2 breaks long words anywhere, producing e.g.
    ``C:\\Windows\\System32\\cmd.ex e``. Explicit line breaks keep every
    character.  The original fix broke at *every* separator, turning one
    evidence path into an 8-9 line vertical stack; breaks are now bounded to
    roughly one per 48 characters while still preferring separator positions.
    """
    t = _s(text)
    if len(t) <= threshold:
        return t

    def _break(match):
        token = match.group(0)
        if len(token) <= threshold:
            return token
        width = max(threshold, min(48, len(token) - 1))
        chunks: List[str] = []
        current = ""
        for char in token:
            current += char
            if len(current) >= width and char in "\\/":
                chunks.append(current)
                current = ""
            elif len(current) >= width * 2:
                chunks.append(current)
                current = ""
        if current:
            chunks.append(current)
        if len(chunks) == 1:
            chunks = [token[:width], token[width:]]
        return "\n".join(chunks)

    return re.sub(r"[^\s]+", _break, t)


def _fit_cell(text: Any, limit: int = 5000) -> str:
    """Bound a table cell without silent loss: an explicit marker is printed.

    Realistic IOC values are far shorter than `limit`; the marker only appears
    for pathological input and always points to the complete value in JSON.
    """
    t = _soft_wrap(text)
    if len(t) <= limit:
        return t
    return t[: limit - len("\n… [truncated; full value in JSON]")] + "\n… [truncated; full value in JSON]"


_FONT_CACHE: Dict[str, Tuple[Path, Path]] = {}


def _embedded_font_paths() -> Tuple[Path, Path]:
    """Return DejaVu TTF copies whose *embedded* PDF name is 'ClueSans'.

    fpdf2 uses the TrueType name table for the PDF BaseFont, not the family alias passed
    to add_font(). Renaming the name records keeps the glyphs byte-identical while making
    the generated PDF self-describing (and keeps the historic pdffonts assertion valid).
    Falls back to the untouched bundled files if fontTools is unavailable.
    """
    cached = _FONT_CACHE.get("paths")
    if cached is not None:
        return cached
    assets = Path(__file__).resolve().parent.parent / "assets"
    reg, bold = assets / "DejaVuSans.ttf", assets / "DejaVuSans-Bold.ttf"
    if not (reg.is_file() and bold.is_file()):
        raise RuntimeError(f"bundled DejaVu fonts missing from {assets}")
    try:
        from fontTools.ttLib import TTFont
        tmp = Path(tempfile.mkdtemp(prefix="cluestream_pdf_fonts_"))
        os.chmod(tmp, 0o700)
        atexit.register(shutil.rmtree, str(tmp), True)  # cleanup on interpreter exit
        renamed: List[Path] = []
        for src, style, ps in ((reg, "Regular", "ClueSans"),
                               (bold, "Bold", "ClueSans-Bold")):
            out = tmp / f"{ps}.ttf"
            tt = TTFont(str(src))
            for record in tt["name"].names:
                enc = "utf-16-be" if record.platformID == 3 else "latin-1"
                values = {1: "ClueSans", 2: style, 3: ps, 4: "ClueSans",
                          6: ps, 16: "ClueSans", 17: style}
                value = values.get(record.nameID)
                if value is not None:
                    record.string = value.encode(enc, errors="replace")
            tt.save(str(out))
            tt.close()
            os.chmod(out, 0o600)
            renamed.append(out)
        result = (renamed[0], renamed[1])
    except Exception:
        result = (reg, bold)
    _FONT_CACHE["paths"] = result
    return result


class _Dossier(FPDF):
    """FPDF subclass adding a consistent, versioned footer to every page."""

    def __init__(self, scan_id: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.scan_id = _s(scan_id, "N/A")
        self.set_auto_page_break(auto=True, margin=18)
        self.set_margins(_MARGIN, _MARGIN, _MARGIN)
        self.set_title(f"CLUESTREAM Investigation Dossier - {self.scan_id}")
        self.set_author(f"CLUESTREAM {VERSION}")
        self.set_creator(f"CLUESTREAM {VERSION} - Offline Security Investigation Platform")
        reg, bold = _embedded_font_paths()
        self.add_font("ClueSans", "", str(reg))
        self.add_font("ClueSans", "B", str(bold))
        self.set_font("ClueSans", size=9)

    def footer(self) -> None:
        self.set_y(-13)
        self.set_font("ClueSans", size=7)
        self.set_text_color(140, 140, 140)
        self.cell(
            0, 4,
            f"CLUESTREAM {VERSION} Security Investigation Platform - CONFIDENTIAL "
            f"| Scan: {self.scan_id} | Page {self.page_no()}",
            align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT,
        )


def _heading(pdf: _Dossier, text: str, level: int = 1) -> None:
    pdf.set_text_color(*_DARK)
    if level == 1:
        pdf.set_font("ClueSans", "B", 15)
        pdf.ln(3)
    else:
        pdf.set_font("ClueSans", "B", 11)
        pdf.ln(1.5)
    pdf.cell(0, 7 if level == 1 else 6, _s(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_draw_color(210, 218, 230)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(2)
    pdf.set_font("ClueSans", size=9)
    pdf.set_text_color(0, 0, 0)


def _para(pdf: _Dossier, text: Any, size: float = 9, color=(45, 45, 45)) -> None:
    pdf.set_font("ClueSans", size=size)
    pdf.set_text_color(*color)
    pdf.multi_cell(_CONTENT_W, _LINE_H, _s(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(1)


def _bullet(pdf: _Dossier, text: Any) -> None:
    pdf.set_font("ClueSans", size=9)
    pdf.set_text_color(45, 45, 45)
    pdf.multi_cell(_CONTENT_W, _LINE_H, "- " + _s(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def _kv_table(pdf: _Dossier, rows: Sequence[Sequence[Any]], key_w: float = 52) -> None:
    pdf.set_font("ClueSans", size=8.5)
    for key, value in rows:
        y0 = pdf.get_y()
        pdf.set_font("ClueSans", "B", 8.5)
        pdf.multi_cell(key_w, _LINE_H, _s(key), border=0, new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.set_xy(pdf.l_margin + key_w, y0)
        pdf.set_font("ClueSans", size=8.5)
        pdf.multi_cell(_CONTENT_W - key_w, _LINE_H, _soft_wrap(value), border=0,
                       new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(1)


def _wrapped_lines(pdf: _Dossier, text: str, width: float) -> int:
    """Number of visual lines a cell occupies, using the renderer's own wrapping.

    fpdf2 can compute the wrapped lines without drawing them; falling back to a
    character estimate keeps this working with older fpdf2 releases.
    """
    x, y = pdf.get_x(), pdf.get_y()
    try:
        try:
            lines = pdf.multi_cell(width, _LINE_H, text, border=0,
                                   dry_run=True, output="LINES")
            return max(1, len(lines))
        except (TypeError, ValueError):
            approx_chars = max(1, int(width / 1.7))
            return max(1, math.ceil(len(text) / approx_chars), text.count("\n") + 1)
    finally:
        pdf.set_xy(x, y)


def _table_widths(headers: Sequence[str], rows: Sequence[Sequence[Any]],
                  min_w: float = 14.0, max_w: float = 70.0) -> List[float]:
    """Allocate PDF column width from the longest visible cell per column.

    Long narrative columns ('Why it matters', 'Finding') get more room instead
    of being clipped to an equal share of the page.
    """
    cols = max(1, len(headers))
    samples = list(rows)[:25]
    weights: List[float] = []
    for i in range(cols):
        longest = len(str(headers[i])) if i < len(headers) else 1
        for row in samples:
            if i < len(row):
                longest = max(longest, len(str(row[i])))
        weights.append(min(max_w, max(min_w, float(longest))))
    scale = _CONTENT_W / max(1.0, sum(weights))
    widths = [max(min_w, w * scale) for w in weights]
    total = sum(widths)
    return [w * _CONTENT_W / total for w in widths]


def _table(pdf: _Dossier, headers: Sequence[str], rows: Iterable[Sequence[Any]],
           widths: Sequence[float], max_rows: int | None = None) -> None:
    pdf.set_font("ClueSans", "B", 8)
    pdf.set_fill_color(*_LIGHT)
    pdf.set_text_color(*_DARK)
    for head, width in zip(headers, widths):
        pdf.cell(width, 6, _s(head), border=0, fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.ln(6)
    pdf.set_font("ClueSans", size=8)
    pdf.set_text_color(0, 0, 0)
    count = 0
    for row in rows:
        if max_rows is not None and count >= max_rows:
            break
        count += 1
        # Reserve the height the cells will really occupy. A hard cap here used
        # to reserve fewer lines than multi_cell drew, so long rows overlapped.
        capped = [_fit_cell(value) for value in row]
        line_counts = [_wrapped_lines(pdf, text, width)
                       for text, width in zip(capped, widths)]
        height = _LINE_H * max(1, max(line_counts, default=1))
        if pdf.get_y() + height > pdf.h - 18:
            pdf.add_page()
            pdf.set_font("ClueSans", "B", 8)
            for head, width in zip(headers, widths):
                pdf.cell(width, 6, _s(head), fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.ln(6)
            pdf.set_font("ClueSans", size=8)
        x0, y0 = pdf.get_x(), pdf.get_y()
        for text, width in zip(capped, widths):
            pdf.multi_cell(width, _LINE_H, text, border=0,
                           new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.set_xy(x0, y0 + height)
        pdf.set_draw_color(230, 230, 230)
        pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(2)


def save_pdf_report(result_dict: Dict, output_file: str, profile: str = "full") -> None:
    """Generate the professional PDF dossier using the offline fpdf2 renderer.

    ``profile="narrative"`` writes the bounded 10-15-page investigation narrative.
    """
    check_profile(profile)
    if profile == "narrative":
        save_narrative_profile(build_narrative(result_dict), output_file, "pdf")
        return
    if XPos is None or FPDF is object:
        raise RuntimeError("PDF export needs fpdf2 (pip install fpdf2)")
    alerts: List[Dict] = result_dict.get("alerts") or []
    incidents: List[Dict] = result_dict.get("incidents") or []
    iocs: Dict = result_dict.get("iocs") or {}
    chains: List[Dict] = result_dict.get("attack_chains") or []
    risk: Dict = result_dict.get("risk_score") or {}
    mitre: Dict = result_dict.get("mitre_coverage") or {}
    summary: Dict = result_dict.get("summary") or {}
    ingestion: Dict = _ingestion_summary(result_dict)
    scan_id = _s(result_dict.get("scan_id"), "N/A")
    sev = _sev_counts(alerts)
    pri = _priority_counts(incidents)
    risk_cls = _s(risk.get("classification"), "LOW")
    try:
        risk_num = float(risk.get("risk_score", 0.0))
    except (TypeError, ValueError):
        risk_num = 0.0

    pdf = _Dossier(scan_id)

    # ── Cover ─────────────────────────────────────────────────────────────────
    pdf.add_page()
    pdf.ln(28)
    pdf.set_font("ClueSans", "B", 26)
    pdf.set_text_color(*_DARK)
    pdf.cell(0, 14, "CLUESTREAM", align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("ClueSans", size=12)
    pdf.set_text_color(*_GREY)
    pdf.cell(0, 9, "Offline & Live Security Investigation & Evidence Intelligence Platform",
             align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("ClueSans", size=9)
    pdf.cell(0, 7, "FROM RAW LOGS TO CLEAR EVIDENCE",
             align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.cell(0, 7, "CONFIDENTIAL SECURITY INVESTIGATION DOSSIER",
             align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(12)
    _kv_table(pdf, [
        ("Scan ID", scan_id),
        ("Mode", result_dict.get("mode")),
        ("Started", _fmt_ts(result_dict.get("started_at"))),
        ("Completed", _fmt_ts(result_dict.get("completed_at"))),
        ("Input source", _s(result_dict.get("input_source"))),
        ("CLUESTREAM version", VERSION),
    ])
    pdf.ln(4)
    rgb = _SEV_RGB.get(risk_cls.upper(), (123, 237, 159))
    pdf.set_fill_color(*rgb)
    pdf.set_text_color(20, 20, 20)
    pdf.set_font("ClueSans", "B", 13)
    pdf.cell(0, 12, f"Overall Risk: {risk_cls} ({risk_num:.1f}/100)",
             align="C", fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_text_color(0, 0, 0)
    _para(pdf, "This report contains observed evidence, parsed and normalised events, rule-based "
               "detections, correlated activity and inferred investigation leads. Inferences are "
               "labelled and are not presented as confirmed evidence.", size=8, color=_GREY)

    # ── Analyst-first brief on the cover page ────────────────────────────────
    intelligence = build_intelligence(result_dict)

    def _brief_h1(t): _heading(pdf, t, 1)
    def _brief_h2(t): _heading(pdf, t, 2)
    def _brief_h3(t): _heading(pdf, t, 2)
    def _brief_para(t): _para(pdf, _s(t), size=8)
    def _brief_kv(rows): _kv_table(pdf, [(str(k), _s(v)) for k, v in rows])
    def _brief_table(headers, rows):
        sample = [[_s(c) for c in row] for row in list(rows)[:25]]
        _table(pdf, [str(h) for h in headers], sample,
               widths=_table_widths(headers, sample), max_rows=25)

    render_blocks({"blocks": brief_blocks(intelligence)}, h1=_brief_h1, h2=_brief_h2,
                  h3=_brief_h3, para=_brief_para, table=_brief_table, kv=_brief_kv)

    # ── Executive summary ─────────────────────────────────────────────────────
    pdf.add_page()
    _heading(pdf, "1. Executive Summary")
    _table(pdf, ["Metric", "Value"], [
        ("Alerts", len(alerts)),
        ("Incidents", len(incidents)),
        ("IOCs", _ioc_total(iocs)),
        ("MITRE techniques", mitre.get("unique_techniques", 0)),
        ("Events parsed", ingestion["parsed_events"]),
        ("Malformed events", ingestion["malformed_events"]),
    ], widths=[100, 78])
    _heading(pdf, "Alert severity distribution", 2)
    _table(pdf, ["Severity", "Count"], [(s, sev[s]) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")],
           widths=[100, 78])
    _heading(pdf, "Incident priority distribution", 2)
    _table(pdf, ["Priority", "Count"], [(p, pri[p]) for p in ("P1", "P2", "P3", "P4")],
           widths=[100, 78])
    note = _suppression_note(result_dict)
    if note:
        _para(pdf, note, size=8, color=_GREY)
    _heading(pdf, "Ingestion summary", 2)
    _para(
        pdf,
        f"Execution time: {_s(summary.get('execution_time_secs', 0))}s | "
        f"Files processed: {_s(ingestion['files_processed'])} | "
        f"Events parsed: {_s(ingestion['parsed_events'])} | "
        f"Malformed: {_s(ingestion['malformed_events'])} | "
        f"Quality: {ingestion['ingestion_quality']:.1f}%",
    )

    # ── Incident triage ───────────────────────────────────────────────────────
    pdf.add_page()
    _heading(pdf, "2. Incident Triage")
    if not incidents:
        _para(pdf, "No incidents detected.")
    else:
        for idx, inc in enumerate(sorted(
            incidents,
            key=lambda x: (-_pri_rank(x.get("priority", "P4")), -_sev_rank(x.get("severity", "LOW"))),
        )[:5], start=1):
            pdf.set_font("ClueSans", "B", 9)
            pdf.set_text_color(*_DARK)
            pdf.multi_cell(_CONTENT_W, _LINE_H,
                           f"{idx}. {_s(inc.get('title'))} [{_s(inc.get('priority'))} / "
                           f"{_s(inc.get('severity'))}]", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_font("ClueSans", size=8)
            pdf.set_text_color(0, 0, 0)
            techs = ", ".join(_s(t.get("id")) for t in (inc.get("mitre_techniques") or [])[:5]) or "-"
            _para(pdf,
                  f"ID: {_s(inc.get('incident_id'))} | Alerts: {_s(inc.get('alert_count', 0))} | "
                  f"Confidence: {_s(inc.get('confidence', 0))}% | First: {_fmt_ts(inc.get('first_seen'))} | "
                  f"Last: {_fmt_ts(inc.get('last_seen'))}", size=8)
            _para(pdf, f"IPs: {_s(', '.join(inc.get('source_ips') or [])[:3])} | "
                       f"Users: {_s(', '.join(inc.get('affected_users') or [])[:3])} | MITRE: {techs}", size=8)
            _para(pdf, _s(inc.get("description")), size=8)
            for rec in (inc.get("recommendations") or [])[:3]:
                _bullet(pdf, _s(rec))
            pdf.ln(2)

    # ── Alerts & timeline ─────────────────────────────────────────────────────
    pdf.add_page()
    _heading(pdf, "3. Alert Details (top 25)")
    alert_rows = []
    for a in sorted(alerts, key=lambda x: -_sev_rank(x.get("severity", "LOW")))[:25]:
        mitre_info = a.get("mitre_attack") or {}
        alert_rows.append((
            _s(a.get("severity")), _s(a.get("alert_type")), _s(a.get("name")),
            _s(a.get("source_ip") or "-"), _s(a.get("username") or "-"),
            f"{_s(a.get('confidence', 0))}%", _s(mitre_info.get("id", "-")),
        ))
    if alert_rows:
        _table(pdf,
               ["Sev", "Type", "Name", "Source IP", "User", "Conf", "MITRE"],
               alert_rows, widths=[18, 23, 42, 28, 27, 14, 26], max_rows=25)
        for a in sorted(alerts, key=lambda x: -_sev_rank(x.get("severity", "LOW")))[:5]:
            _para(pdf, f"{_s(a.get('name'))}: {_s(_explain(a))}", size=7, color=_GREY)
    else:
        _para(pdf, "No alerts generated.")
    if len(alerts) > 25:
        _para(pdf, f"Showing 25 of {len(alerts)} alerts. Complete list in Appendix E / JSON report.",
              size=8, color=_GREY)

    _heading(pdf, "4. Timeline (all sources)", 2)
    rows = _timeline_rows(result_dict, 20)
    if rows:
        _table(pdf, ["Time", "Severity", "Alert", "Source"], [
            (_fmt_ts(r.get("timestamp")), _s(r.get("severity")), _s(r.get("alert_type")),
             f"{_s(r.get('source_file'))}:{_s(r.get('line_number'))}")
            for r in rows
        ], widths=[40, 22, 50, 66], max_rows=20)
    else:
        _para(pdf, "No timeline entries.")

    # ── Attack chain & MITRE ──────────────────────────────────────────────────
    pdf.add_page()
    _heading(pdf, "5. Attack Chain Reconstruction")
    if not chains:
        _para(pdf, "No attack chain data.")
    else:
        for idx, chain in enumerate(chains[:3], start=1):
            pdf.set_font("ClueSans", "B", 9)
            pdf.multi_cell(_CONTENT_W, _LINE_H,
                           f"Chain {idx}/{len(chains)}: {_s(chain.get('chain_id'))}",
                           new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            _para(pdf,
                  f"{_s(chain.get('summary'))} | Confidence: {_s(chain.get('confidence', 0))}% | "
                  f"Coverage: {_s(chain.get('observed_stages', 0))}/{_s(chain.get('total_stages', 11))} "
                  f"stages ({_s(chain.get('coverage_pct', 0))}%)", size=8)
            _table(pdf, ["Stage", "Status", "Confidence", "Techniques"], [
                (_s(s.get("stage_name")), _s(s.get("status")),
                 f"{_s(s.get('confidence', 0))}%",
                 ", ".join(_s(t.get("id")) for t in (s.get("techniques") or [])[:3]) or "-")
                for s in (chain.get("stages") or [])
            ], widths=[48, 30, 26, 74], max_rows=12)

    _heading(pdf, "6. MITRE ATT&CK Coverage", 2)
    heatmap = mitre.get("technique_heatmap") or {}
    _para(pdf, f"{_s(mitre.get('unique_techniques', 0))} unique technique(s) across "
               f"{len(set(_s(v.get('tactic')) for v in heatmap.values()))} tactic(s).", size=8)
    if heatmap:
        _table(pdf, ["ID", "Name", "Tactic", "Severity", "Hits"], [
            (_s(tid), _s(entry.get("name")), _s(entry.get("tactic")),
             _s(entry.get("max_severity")), f"x{_s(entry.get('count', 0))}")
            for tid, entry in sorted(heatmap.items())[:10]
        ], widths=[20, 52, 42, 28, 18], max_rows=10)
    else:
        _para(pdf, "No MITRE techniques mapped.")

    # ── IOC & risk ────────────────────────────────────────────────────────────
    pdf.add_page()
    _heading(pdf, "7. IOC Intelligence")
    _para(pdf, f"Total unique IOCs: {_ioc_total(iocs)}", size=8)
    for key, label in IOC_CATEGORIES:
        vals = iocs.get(key) or []
        if not vals:
            continue
        pdf.set_font("ClueSans", "B", 9)
        pdf.cell(0, 6, f"{_s(label)} ({len(vals)})", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        # AUD-PDF-01: values are wrapped by multi_cell, never clipped. A longer
        # IP/username list stays complete; only the preview count is bounded and
        # explicitly disclosed (full detail remains in the JSON export).
        for value in vals[:10]:
            _bullet(pdf, _soft_wrap(value))
        if len(vals) > 10:
            _para(pdf, f"... {len(vals) - 10} more (full values in JSON report)", size=7, color=_GREY)
        pdf.ln(1)

    provenance = _ioc_provenance_rows(result_dict)
    if provenance:
        _heading(pdf, "IOC provenance", 2)
        # AUD-PDF-02: multi_cell wraps long values; compact source labels keep
        # the table readable without discarding the full path (kept in JSON).
        _table(pdf, ["Entity", "Obs. conf", "Source", "First seen", "Last seen"], [
            (_s(r["value"]), _s(r["confidence"]), _short_source(r["source_file"]),
             _s(r["first_seen"]), _s(r["last_seen"]))
            for r in provenance
        ], widths=[46, 20, 40, 34, 34], max_rows=40)

    _heading(pdf, "8. Risk Assessment", 2)
    _para(pdf, f"Risk Score: {risk_num:.1f}/100 - {risk_cls}", size=10)
    _para(pdf, _s(risk.get("explanation")), size=8)
    breakdown = risk.get("breakdown") or {}
    if breakdown:
        _table(pdf, ["Factor", "Score", "Evidence"], [
            (label, f"{_s(data.get('points', 0))}/{_s(data.get('max', 0))}",
             _s(data.get("evidence")))
            for label, data in breakdown.items()
        ], widths=[44, 22, 112], max_rows=30)

    # ── Appendix ──────────────────────────────────────────────────────────────
    pdf.add_page()
    _heading(pdf, "9. Technical Appendix")
    _heading(pdf, "Analysis configuration", 2)
    _kv_table(pdf, [
        ("Scan ID", scan_id),
        ("CLUESTREAM version", VERSION),
        ("Input source", _s(result_dict.get("input_source"))),
        ("Analysis mode", result_dict.get("mode")),
        ("Started", _fmt_ts(result_dict.get("started_at"))),
        ("Completed", _fmt_ts(result_dict.get("completed_at"))),
        ("Execution time", f"{_s(summary.get('execution_time_secs', 0))} seconds"),
    ])
    _heading(pdf, "Limitations & evidence notes", 2)
    limits = (result_dict.get("detection_metrics") or {}).get("limits") or {}
    if limits.get("event_limit_reached"):
        _bullet(pdf, f"Event limit reached ({_s(limits.get('max_events'))} events configured): "
                     f"analysis stopped at the cap; {_s(result_dict.get('parsed_events', 0))} events were "
                     f"analysed in this run. Remaining input was skipped, not failed.")
    _bullet(pdf, "Observed evidence, parsed events and inferred leads are distinguished throughout this report.")
    _bullet(pdf, "MITRE technique mappings are INFERRED from alert types (basis: inferred_from_alert_type) "
                 "against pinned MITRE ATT&CK Enterprise v14.1; they are investigative leads, not confirmed evidence.")
    _bullet(pdf, "IP classification never implies maliciousness. Offline analysis only; no external lookups were made.")

    _cog_blocks = cognitive_blocks(result_dict)
    if _cog_blocks:
        pdf.add_page()
        render_blocks({"blocks": _cog_blocks}, h1=lambda t: _heading(pdf, t, 1),
                      h2=lambda t: _heading(pdf, t, 2), h3=lambda t: _heading(pdf, t, 2),
                      para=lambda t: _para(pdf, _s(t), size=8),
                      table=lambda h, r: None, kv=lambda r: None)

    # ── Evidence-first enhanced appendix (enhanced mode only) ────────────────
    _prepared = prepare_report_data(result_dict)
    if _prepared["has_enhanced"]:
        pdf.add_page()
        def _e_h1(t): _heading(pdf, t, 1)
        def _e_h2(t): _heading(pdf, t, 2)
        def _e_h3(t): _heading(pdf, t, 2)
        def _e_para(t): _para(pdf, _s(t), size=8)
        def _e_kv(rows): _kv_table(pdf, [(str(k), str(v)) for k, v in rows])
        def _e_table(headers, rows):
            sample = [[_s(c) for c in row] for row in list(rows)[:30]]
            _table(pdf, [str(h) for h in headers], sample,
                   widths=_table_widths(headers, sample), max_rows=30)
        render_blocks(_prepared, h1=_e_h1, h2=_e_h2, h3=_e_h3,
                      para=_e_para, table=_e_table, kv=_e_kv)

    # ── Appendices A–E: complete supporting detail ───────────────────────────
    def _app_h1(t): _heading(pdf, t, 1)
    def _app_h2(t): _heading(pdf, t, 2)
    def _app_h3(t): _heading(pdf, t, 2)
    def _app_para(t): _para(pdf, _s(t), size=8)
    def _app_kv(rows): _kv_table(pdf, [(str(k), str(v)) for k, v in rows])
    def _app_table(headers, rows):
        sample = [[_s(c) for c in row] for row in list(rows)[:40]]
        _table(pdf, [str(h) for h in headers], sample,
               widths=_table_widths(headers, sample), max_rows=40)

    pdf.add_page()
    render_blocks({"blocks": appendix_blocks(intelligence)}, h1=_app_h1, h2=_app_h2,
                  h3=_app_h3, para=_app_para, table=_app_table, kv=_app_kv)

    out = Path(output_file)
    out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    pdf.output(str(out))
    # Reports contain analysis results and IOCs; never leave them world-readable.
    os.chmod(out, 0o600)
