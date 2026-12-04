"""CLUESTREAM reporting package: one module per output format."""
from __future__ import annotations

from ._common import _fmt_ts, _ioc_total, _open_write, _pri_rank, _priority_counts, _sev_counts, _sev_rank
from .narrative import (build_narrative, narrative_blocks, render_narrative_html,
                        render_narrative_txt)
from .json_report import save_json_report
from .txt_report import DIVIDER, _txt_header, save_text_report
from .html_report import _scale_font_sizes, save_html_report
from .pdf_report import _pdf_font_css, save_pdf_report
from .docx_report import save_docx_report

__all__ = ["save_json_report", "save_text_report", "save_html_report", "save_pdf_report", "save_docx_report", "build_narrative", "narrative_blocks", "render_narrative_html", "render_narrative_txt", "_fmt_ts", "_ioc_total", "_open_write", "_pri_rank", "_priority_counts", "_scale_font_sizes", "_sev_counts", "_sev_rank", "_pdf_font_css", "_txt_header", "DIVIDER"]
