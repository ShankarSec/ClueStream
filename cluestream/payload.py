"""Safe, offline decoding of encoded payloads for investigation.

This module *recognises and decodes* text only. It never executes decoded
content, never visits extracted URLs and never runs commands found inside a
payload. Decoded output is always labelled as potentially untrusted and is kept
separate from the original evidence.

Supported reversible encodings (in priority order):

* HTML entities (``&lt;script&gt;``)
* URL / percent encoding (``%3Cscript%3E``), including repeated encoding
* Base64 (standard alphabet, padded)
* Hexadecimal (contiguous even-length hex strings)

Limits are deliberately strict and configurable: input size, decoded size,
nesting depth, number of decoding steps and wall-clock time. When a limit is
reached decoding stops, the partial result is returned, and the limit is named
in ``limits_exceeded`` — it is never silently truncated.
"""
from __future__ import annotations

import base64
import binascii
import html
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import unquote_plus

# Defaults are conservative: investigation text, not arbitrary binaries.
DEFAULT_MAX_INPUT_BYTES = 64 * 1024
DEFAULT_MAX_DECODED_BYTES = 256 * 1024
DEFAULT_MAX_DEPTH = 4
DEFAULT_MAX_STEPS = 12
DEFAULT_MAX_SECONDS = 0.5

_HEX_TOKEN = re.compile(r"(?<![0-9A-Za-z])([0-9A-Fa-f]{16,})(?![0-9A-Za-z])")
_B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
_PCT_TOKEN = re.compile(r"%[0-9A-Fa-f]{2}")
_ENTITY_TOKEN = re.compile(r"&(?:#\d+|#x[0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]{1,31});")
_URL_OBSERVATION = re.compile(r"https?://[^\s\"'<>]{4,}", re.I)
_SHELL_OBSERVATION = re.compile(
    r"(?:\b(?:bash|sh|cmd\.exe|powershell|python|perl|nc|curl|wget)\b\s*[-/]|\$\(|`|\|\s*sh\b)", re.I)

UNTRUSTED_NOTICE = (
    "Decoded content is potentially untrusted data extracted from a log line. "
    "It has NOT been executed, fetched or interpreted by CLUESTREAM."
)


@dataclass(frozen=True)
class DecodeStep:
    """One reversible transform applied to the payload."""

    encoding: str
    input_preview: str
    output_preview: str
    input_length: int
    output_length: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "encoding": self.encoding,
            "input_preview": self.input_preview,
            "output_preview": self.output_preview,
            "input_length": self.input_length,
            "output_length": self.output_length,
        }


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    good = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return good / len(text)


def _decode_html(text: str) -> Optional[str]:
    if not _ENTITY_TOKEN.search(text):
        return None
    out = html.unescape(text)
    return out if out != text else None


def _decode_url(text: str) -> Optional[str]:
    if not _PCT_TOKEN.search(text):
        return None
    out = unquote_plus(text)
    return out if out != text else None


def _maybe_text(raw: bytes) -> Optional[str]:
    """Accept a decoded byte string only when it is plausibly human-readable."""
    try:
        out = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not out or _printable_ratio(out) < 0.85:
        return None
    return out


def _decode_b64(text: str) -> Optional[str]:
    for match in _B64_TOKEN.finditer(text):
        token = match.group(1)
        if len(token) % 4:
            continue
        try:
            raw = base64.b64decode(token, validate=True)
        except (binascii.Error, ValueError):
            continue
        out = _maybe_text(raw)
        if out is None:
            continue
        # Replace only the token, preserving surrounding evidence text.
        return text[:match.start(1)] + out + text[match.end(1):]
    return None


def _decode_hex(text: str) -> Optional[str]:
    for match in _HEX_TOKEN.finditer(text):
        token = match.group(1)
        if len(token) % 2:
            continue
        try:
            raw = bytes.fromhex(token)
        except ValueError:
            continue
        out = _maybe_text(raw)
        if out is None:
            continue
        return text[:match.start(1)] + out + text[match.end(1):]
    return None


_DECODERS = (
    ("html_entities", _decode_html),
    ("url_encoding", _decode_url),
    ("base64", _decode_b64),
    ("hex", _decode_hex),
)


def analyze_payload(
    value: str,
    *,
    max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES,
    max_decoded_bytes: int = DEFAULT_MAX_DECODED_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_steps: int = DEFAULT_MAX_STEPS,
    max_seconds: float = DEFAULT_MAX_SECONDS,
) -> Dict[str, Any]:
    """Decode ``value`` safely and return an evidence-preserving report.

    The returned mapping always contains the original text (``original``), the
    decoded text (``decoded``), an ordered list of ``steps``, the encodings
    detected, and the limits that were applied. No field in the result is
    executed or fetched.
    """
    if not isinstance(value, str):
        raise TypeError("payload must be a string")
    for name, limit in (("max_input_bytes", max_input_bytes), ("max_decoded_bytes", max_decoded_bytes),
                        ("max_depth", max_depth), ("max_steps", max_steps)):
        if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
            raise ValueError(f"{name} must be a positive integer")
    if not isinstance(max_seconds, (int, float)) or isinstance(max_seconds, bool) or max_seconds <= 0:
        raise ValueError("max_seconds must be a positive number")

    original_bytes = value.encode("utf-8", "replace")
    truncated = len(original_bytes) > max_input_bytes
    working = original_bytes[:max_input_bytes].decode("utf-8", "ignore")

    deadline = time.monotonic() + max_seconds
    steps: List[DecodeStep] = []
    encodings: List[str] = []
    limits_exceeded: List[str] = []
    if truncated:
        limits_exceeded.append("input_size")

    for _ in range(max_steps):
        if time.monotonic() > deadline:
            limits_exceeded.append("time")
            break
        if len(steps) >= max_depth:
            limits_exceeded.append("nesting")
            break
        applied = False
        for encoding, decoder in _DECODERS:
            if encoding in encodings and len([s for s in steps if s["encoding"] == encoding]) >= max_depth:
                continue
            try:
                out = decoder(working)
            except (ValueError, RecursionError, OverflowError):
                out = None  # malformed encoding: keep the original text
            if out is None or out == working:
                continue
            if len(out.encode("utf-8", "replace")) > max_decoded_bytes:
                limits_exceeded.append("decoded_size")
                break
            steps.append(DecodeStep(
                encoding=encoding,
                input_preview=working[:200],
                output_preview=out[:200],
                input_length=len(working),
                output_length=len(out),
            ).to_dict())
            encodings.append(encoding)
            working = out
            applied = True
            break
        if not applied:
            break

    observations = {
        "contains_url_literal": bool(_URL_OBSERVATION.search(working)),
        "contains_shell_like_text": bool(_SHELL_OBSERVATION.search(working)),
        "urls_fetched": False,
        "commands_executed": False,
    }

    return {
        "original": value if not truncated else working,
        "decoded": working,
        "steps": steps,
        "encodings_detected": encodings,
        "depth": len(steps),
        "truncated": truncated,
        "limits": {
            "max_input_bytes": max_input_bytes,
            "max_decoded_bytes": max_decoded_bytes,
            "max_depth": max_depth,
            "max_steps": max_steps,
            "max_seconds": max_seconds,
        },
        "limits_exceeded": limits_exceeded,
        "safety_notice": UNTRUSTED_NOTICE,
        "observations": observations,
    }


# Backwards-friendly, descriptive alias for callers that only need a summary.
decode_for_investigation = analyze_payload
