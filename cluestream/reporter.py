"""
Backward-compatible facade: report writers now live in the `cluestream.reporting` package
(json_report, txt_report, html_report, pdf_report, docx_report).
"""
from __future__ import annotations

from .reporting import (
    save_json_report,
    save_text_report,
    save_html_report,
    save_pdf_report,
    save_docx_report,
    build_narrative,
    narrative_blocks,
    render_narrative_html,
    render_narrative_txt,
    _fmt_ts,
    _ioc_total,
    _open_write,
    _pri_rank,
    _priority_counts,
    _scale_font_sizes,
    _sev_counts,
    _sev_rank,
    _pdf_font_css,
    _txt_header,
    DIVIDER,
)

__all__ = [
    "save_json_report",
    "save_text_report",
    "save_html_report",
    "save_pdf_report",
    "save_docx_report",
    "build_narrative",
    "narrative_blocks",
    "render_narrative_html",
    "render_narrative_txt",
    "_fmt_ts",
    "_ioc_total",
    "_open_write",
    "_pri_rank",
    "_priority_counts",
    "_scale_font_sizes",
    "_sev_counts",
    "_sev_rank",
    "_pdf_font_css",
    "_txt_header",
    "DIVIDER",
]
