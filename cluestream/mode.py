"""Operation mode definitions for ClueStream dual-mode platform.

Defines the OperationMode enum and helpers so every component can check
whether it is running in offline, live, or hybrid mode. Offline mode must
never import network-dependent modules.
"""
from __future__ import annotations

import os
from enum import Enum
from typing import Optional


class OperationMode(str, Enum):
    """ClueStream operation mode.

    OFFLINE  — Batch analysis of local files only. Zero network code.
    LIVE     — Real-time ingestion, REST API, streaming detection.
    HYBRID   — Offline analysis with optional live alert forwarding.
    """

    OFFLINE = "offline"
    LIVE = "live"
    HYBRID = "hybrid"


def detect_mode(mode_str: Optional[str] = None) -> OperationMode:
    """Detect and validate the operation mode.

    Priority:
      1. Explicit ``mode_str`` argument
      2. ``CLUESTREAM_MODE`` environment variable
      3. Default: ``OperationMode.OFFLINE``

    Raises:
        ValueError: If the resolved mode string is not a valid OperationMode.
    """
    if mode_str is None:
        mode_str = os.environ.get("CLUESTREAM_MODE", "offline").strip()
    try:
        return OperationMode(mode_str.lower())
    except ValueError:
        valid = ", ".join(m.value for m in OperationMode)
        raise ValueError(
            f"Invalid operation mode '{mode_str}'. Valid modes: {valid}"
        ) from None


def is_offline(mode: OperationMode) -> bool:
    """Return True when the mode is strictly offline (no network)."""
    return mode == OperationMode.OFFLINE


def is_live(mode: OperationMode) -> bool:
    """Return True when the mode includes live/networked features."""
    return mode in (OperationMode.LIVE, OperationMode.HYBRID)


def is_hybrid(mode: OperationMode) -> bool:
    """Return True when the mode is hybrid."""
    return mode == OperationMode.HYBRID


__all__ = [
    "OperationMode",
    "detect_mode",
    "is_offline",
    "is_live",
    "is_hybrid",
]
