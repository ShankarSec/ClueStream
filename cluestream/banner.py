"""CLUESTREAM — compact, original CLI identity.

Design goals: unique but restrained, readable on Kali Linux, safe on legacy
console encodings (ASCII only), correct on narrow terminals, and completely
plain when output is piped or ``NO_COLOR`` is set. Static output only.
"""
from __future__ import annotations

import os
import shutil
import sys
from typing import Optional

from .core.constants import VERSION
from .core.design import CLASSIFICATION, TAGLINE, WORDMARK

# ANSI SGR codes (only used when explicitly allowed).
_RESET = "\033[0m"
_BLUE = "\033[38;5;75m"     # restrained blue, matches --accent in the console
_CYAN = "\033[38;5;42m"     # muted cyan, matches --accent-cyan
_DIM = "\033[2m"
_BOLD = "\033[1m"

# Marker that gives the wordmark a distinctive "signal stream" identity.
_MARK = ">>"


def use_color(stream=None) -> bool:
    """Return True only when colour is wanted *and* safe.

    ``NO_COLOR`` (any value, per no-color.org), ``TERM=dumb``, a redirected or
    piped stdout and non-interactive shells all disable colour.  ``FORCE_COLOR``
    / ``CLICOLOR_FORCE`` are the documented opt-in for captured output.
    """
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    forced = bool(os.environ.get("FORCE_COLOR") or os.environ.get("CLICOLOR_FORCE"))
    stream = stream if stream is not None else sys.stdout
    try:
        tty = stream.isatty()
    except Exception:                                    # pragma: no cover - exotic streams
        tty = False
    return forced or tty


def terminal_width(fallback: int = 80) -> int:
    """Best-effort terminal width, clamped to a sensible range."""
    try:
        cols = shutil.get_terminal_size(fallback=(fallback, 24)).columns
    except Exception:                                    # pragma: no cover
        cols = fallback
    return max(40, min(int(cols), 100))


def _paint(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{_RESET}" if enabled and code else text


def render_banner(width: Optional[int] = None, color: Optional[bool] = None,
                  stream=None) -> str:
    """Render the startup banner (no trailing newline).

    ASCII-only: safe with cp1252/cp437/ascii console encodings and shell pipes.
    The frame adapts to the terminal width; narrow terminals get a compact
    two-line form instead of a wrapped box.
    """
    width = width if width is not None else terminal_width()
    width = max(40, min(width, 100))
    enabled = use_color(stream) if color is None else bool(color)
    version = f"v{VERSION}"
    title = f"{_MARK} {WORDMARK}"

    if width < 72:
        head = _paint(f"{title} {version} [OFFLINE]", _BOLD + _BLUE, enabled)
        lines = [
            head,
            "-" * min(width, 68),
            CLASSIFICATION,
            TAGLINE,
        ]
        # Wrap the classification on very narrow terminals without losing words.
        if width < len(CLASSIFICATION):
            lines[-2:] = _wrap(CLASSIFICATION, min(width, 68)) + [TAGLINE]
        return "\n".join(lines)

    inner = width - 2
    rule = "+" + "-" * inner + "+"
    left = f"{title}"
    right = f"OFFLINE  {version}"
    pad = max(1, inner - len(left) - len(right) - 1)
    head = ("| " + _paint(left, _BOLD + _BLUE, enabled) +
            " " * max(1, pad - 1) + _paint(right, _CYAN, enabled) + " |")
    tag = f"| {_paint(CLASSIFICATION, _DIM, enabled)}"
    tag += " " * max(1, inner - 1 - len(CLASSIFICATION)) + "|"
    motto = f"| {_paint(TAGLINE, _CYAN, enabled)}"
    motto += " " * max(1, inner - 1 - len(TAGLINE)) + "|"
    return "\n".join([rule, head, rule, tag, motto, rule])


def _wrap(text: str, width: int) -> list[str]:
    words, lines, cur = text.split(), [], ""
    for word in words:
        if cur and len(cur) + 1 + len(word) > width:
            lines.append(cur)
            cur = word
        else:
            cur = f"{cur} {word}" if cur else word
    if cur:
        lines.append(cur)
    return lines


def render_completion(color: Optional[bool] = None, stream=None) -> str:
    """Compact completion header (replaces the old wide box)."""
    enabled = use_color(stream) if color is None else bool(color)
    return _paint("[+] ANALYSIS COMPLETE", _BOLD + _CYAN, enabled)


def render_phase(name: str, color: Optional[bool] = None, stream=None) -> str:
    enabled = use_color(stream) if color is None else bool(color)
    return _paint(f"[{name}]", _BOLD + _BLUE, enabled)
