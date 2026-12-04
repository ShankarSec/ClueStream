"""Streaming ingestion sources for ClueStream live mode (Phase 4).

Provides real-time log ingestion from:
  * File watcher (polling directory for new/modified files)
  * Syslog listener (UDP/TCP)
  * HTTP log collector (POST endpoint for log submission)

All sources are mode-gated: they only operate in LIVE or HYBRID mode.
"""
from __future__ import annotations

__all__ = []
