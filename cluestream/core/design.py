"""CLUESTREAM — shared visual design tokens.

This module is the single source of truth for the colours used by the CLI
banner and every report writer.  The report CSS templates mirror these values
as custom properties; ``css_variables()`` is used by the HTML report so that
report styling is generated from the same tokens.

Colours are never the only severity indicator: every surface that uses a
severity colour also prints a text label.
"""
from __future__ import annotations

from typing import Dict

from .constants import PRIORITY_COLORS, SEVERITY_COLORS  # canonical severity palette

# ── Brand ────────────────────────────────────────────────────────────────────
WORDMARK = "CLUESTREAM"
TAGLINE = "FROM RAW LOGS TO CLEAR EVIDENCE"
CLASSIFICATION = "OFFLINE SECURITY INVESTIGATION & EVIDENCE INTELLIGENCE PLATFORM"

# ── Typography ───────────────────────────────────────────────────────────────
FONT_UI = "'Segoe UI', system-ui, -apple-system, Arial, sans-serif"
FONT_MONO = "ui-monospace, 'Cascadia Mono', Consolas, monospace"

# ── Palette (dark console / HTML report) ────────────────────────────────────
DARK: Dict[str, str] = {
    "bg": "#0d1420",
    "bg-alt": "#111a29",
    "surface": "#151f2f",
    "surface-alt": "#1a2637",
    "text": "#e6edf6",
    "muted": "#9aacbf",
    "border": "#27364c",
    "border-strong": "#39536f",
    "accent": "#5aa9ff",
    "accent-cyan": "#2de2c5",
    "on-accent": "#081322",
    "success": "#2de2a6",
    "warning": "#f0b429",
    "critical": "#e5484d",
    "info": "#5aa9ff",
    "table-head": "#182436",
    "table-row": "#131c2b",
}

# ── Palette (light console / print) ─────────────────────────────────────────
LIGHT: Dict[str, str] = {
    "bg": "#f4f6fa",
    "bg-alt": "#ebeff5",
    "surface": "#ffffff",
    "surface-alt": "#f7f9fc",
    "text": "#152235",
    "muted": "#5a6b80",
    "border": "#c9d4e2",
    "border-strong": "#9fb1c8",
    "accent": "#1267c4",
    "accent-cyan": "#0f8f83",
    "on-accent": "#ffffff",
    "success": "#08795a",
    "warning": "#8a5a00",
    "critical": "#a8262b",
    "info": "#1267c4",
    "table-head": "#e8eef6",
    "table-row": "#ffffff",
}

# ── Palette (PDF / DOCX — light, print safe) ────────────────────────────────
PRINT: Dict[str, str] = {
    "ink": "#0d2a4a",
    "rule": "#c9d4e2",
    "header-fill": "#e8eef6",
    "muted-ink": "#5a6b80",
}


def css_variables(theme: str = "dark") -> str:
    """Return CSS custom properties for a theme, generated from the tokens."""
    palette = LIGHT if theme == "light" else DARK
    lines = [f"  --{name.replace('_', '-')}: {value};" for name, value in palette.items()]
    lines.append(f"  --text-strong: {palette['text']};")
    lines.append(f"  --font-ui: {FONT_UI};")
    lines.append(f"  --font-mono: {FONT_MONO};")
    for sev, color in SEVERITY_COLORS.items():
        lines.append(f"  --sev-{sev.lower()}: {color};")
    for pri, color in PRIORITY_COLORS.items():
        lines.append(f"  --pri-{pri.lower()}: {color};")
    return ":root {\n" + "\n".join(lines) + "\n}"


def rgb(value: str) -> tuple[int, int, int]:
    """Convert a #rrggbb token to an RGB tuple (used by fpdf2/python-docx)."""
    v = value.lstrip("#")
    return tuple(int(v[i:i + 2], 16) for i in (0, 2, 4))
