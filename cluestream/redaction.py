"""Best-effort redaction of sensitive strings in generated reports.

The canonical JSON report intentionally preserves raw log lines as evidence.
When a report is shared outside a controlled environment, those raw lines can
contain credentials, tokens or unseal keys that were present in the source
logs.  This module masks the common command-line, query-string and key/value
forms without changing the shape of the report.

Redaction is opt-in (``--redact`` or ``report.redact_sensitive: true``) and is
applied to a deep copy, never to in-memory engine results.  It is a safety
net, not a guarantee: unknown secret formats may remain.
"""

from __future__ import annotations

import copy
import re
from typing import Any

_MASK = "<redacted>"

_PATTERNS = (
    # sshpass -p 'secret' / --password secret (plain and URL '+' encoded forms)
    re.compile(r"(?i)(\bsshpass(?:\s|\+)+-p(?:\s|\+)+)([\"']?)([^\s+&\"']+)(\2)"),
    re.compile(r"(?i)(sshpass(?:\s|\+)+-p(?:\s|\+)+)(%27)([^\s+&]+)(%27)"),
    re.compile(r"(?i)((?<!\w)(?:--password|-p)\s+)([\"']?)([^\s\"']+)(\2)"),
    re.compile(r"(?i)(\bpassword\s+)([\"'])([^\"']+)(\2)"),
    # vault operator unseal <key> (plain and URL '+' encoded forms)
    re.compile(r"(?i)(\bvault(?:\s|\+)+operator(?:\s|\+)+unseal(?:\s|\+)+)([^\s+&\"']+)"),
    # URL query parameters whose name suggests a credential
    re.compile(r"([?&][^=&?#]*(?:pass|pwd|token|secret|key|unseal)[^=&?#]*=)([^&#\s\"']+)", re.I),
    # key=value / key: value assignments in free text
    re.compile(r"(?i)(\b(?:password|passwd|pwd|secret|token|api[_-]?key|unseal_key)\s*[=:]\s*)([\"']?)([^\s,'\"&]+)(\2)"),
)


def redact_text(text: str) -> str:
    """Return ``text`` with common credential-like values masked."""
    if not text:
        return text
    out = str(text)
    for pattern in _PATTERNS:
        if pattern.groups == 4:
            out = pattern.sub(lambda m: f"{m.group(1)}{m.group(2)}{_MASK}{m.group(4)}", out)
        elif pattern.groups == 2:
            out = pattern.sub(lambda m: f"{m.group(1)}{_MASK}", out)
        else:  # pragma: no cover - guards against a future pattern edit
            out = pattern.sub(_MASK, out)
    return out


def redact_report_data(data: Any) -> Any:
    """Deep-copy and recursively redact every string value in a report dict."""
    if isinstance(data, str):
        return redact_text(data)
    if isinstance(data, list):
        return [redact_report_data(item) for item in data]
    if isinstance(data, tuple):
        return tuple(redact_report_data(item) for item in data)
    if isinstance(data, dict):
        return {key: redact_report_data(value) for key, value in data.items()}
    return copy.deepcopy(data)
