"""Registry and public entry point for cross-SIEM export adaptation."""
from __future__ import annotations

from pathlib import Path

from . import elastic, graylog, sentinel, splunk, wazuh

# Vendor key -> adapter callable ``(source, destination) -> dict``.
ADAPTERS: dict[str, callable] = {
    "splunk": splunk.adapt,
    "elastic": elastic.adapt,
    "sentinel": sentinel.adapt,
    "wazuh": wazuh.adapt,
    "graylog": graylog.adapt,
}


def supported_vendors() -> list[str]:
    """Return the sorted list of registered vendor keys."""
    return sorted(ADAPTERS)


def adapt_file(vendor: str, source: str | Path, destination: str | Path) -> dict:
    """Convert ``source`` (a vendor export) into a normalized JSONL ``destination``.

    Returns a dict with ``events``, ``skipped`` and ``errors`` counts.  Unknown
    vendors raise ``ValueError``; missing/unreadable input propagates the
    usual ``OSError``.
    """
    key = str(vendor).strip().lower()
    if key not in ADAPTERS:
        raise ValueError(
            f"unsupported SIEM vendor {vendor!r}; supported: {', '.join(supported_vendors())}"
        )
    return ADAPTERS[key](Path(source), Path(destination))
