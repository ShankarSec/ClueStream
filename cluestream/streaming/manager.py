"""Streaming manager for ClueStream live mode (Phase 4).

Coordinates all streaming ingestion sources (file watcher, syslog,
HTTP collector) and the streaming detector. Events flow from sources
into a shared buffer, then through detection, producing real-time alerts.

Mode-gated: only operates in LIVE or HYBRID mode.
"""
from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from ..auth.validation import validate_event_payload_size
from ..engine import create_engine
from ..ingestion import LogParser
from ..mode import OperationMode, detect_mode, is_live
from .buffer import EventBuffer
from .detector import StreamingDetector

LOG = logging.getLogger(__name__)

__all__ = [
    "StreamingManager",
]


class StreamingManager:
    """Coordinates all streaming ingestion sources and detection.

    Architecture:

        Sources (file watcher, syslog, HTTP collector)
            -> shared EventBuffer
            -> StreamingDetector (batch detection)
            -> alerts -> storage/API

    All components are mode-gated. The manager itself is a no-op in
    offline mode.
    """

    def __init__(
        self,
        mode: Optional[OperationMode] = None,
        buffer_size: int = 10_000,
        batch_size: int = 100,
        flush_interval_sec: float = 5.0,
        window_minutes: int = 10,
        detection_config: Optional[dict] = None,
        buffer: Any = None,
    ):
        resolved_mode = detect_mode(mode.value if mode else None)
        if not is_live(resolved_mode):
            raise ValueError(
                f"StreamingManager requires LIVE or HYBRID mode, got {resolved_mode.value}"
            )
        self.mode = resolved_mode
        self._parser = LogParser()
        self.buffer_size = buffer_size
        self.batch_size = batch_size
        self.flush_interval_sec = flush_interval_sec
        self.window_minutes = window_minutes
        self.detection_config = detection_config or {}

        self._lock = threading.Lock()
        self.running = False
        self._flush_stop = threading.Event()
        self._flush_thread: Optional[threading.Thread] = None

        # Shared components
        self.buffer: Any = buffer if buffer is not None else EventBuffer(max_size=buffer_size)
        self.detector: StreamingDetector = StreamingDetector(
            batch_size=batch_size,
            flush_interval_sec=flush_interval_sec,
            window_minutes=window_minutes,
            detection_config=detection_config,
            mode=self.mode,
        )
        self.engine = create_engine(self.mode)

        # Sources
        self._sources: List[Any] = []
        self._source_threads: List[threading.Thread] = []

        # Alert callback (set by API server or storage)
        self._alert_callback: Optional[Callable[[List[dict]], None]] = None

        # Stats
        self.events_ingested = 0
        self.alerts_produced = 0
        self.errors = 0

    # ── Source management ─────────────────────────────────────────

    def add_source(self, source: Any) -> None:
        """Register a streaming ingestion source."""
        with self._lock:
            self._sources.append(source)
        LOG.info("StreamingManager: registered source %s", type(source).__name__)

    def set_alert_callback(
        self, callback: Callable[[List[dict]], None]
    ) -> None:
        """Set a callback to receive produced alerts."""
        self._alert_callback = callback

    # ── Event ingestion ───────────────────────────────────────────

    def _normalize(self, event: Any) -> List[Dict[str, Any]]:
        """Convert a raw source event (text line or vendor dict) to events."""
        try:
            if isinstance(event, str):
                parsed, _stats = self._parser.parse_text(event, "<stream>")
            elif isinstance(event, dict):
                parsed = self._parser.parse_event_dict(event, "<stream>")
                if parsed and parsed[0].event_type in ("json_event", "unknown"):
                    explicit = event.get("event_type") or event.get("_cs_event_type")
                    if isinstance(explicit, str) and explicit.strip():
                        parsed[0].event_type = explicit.strip()[:80]
            else:
                parsed = []
        except (ValueError, TypeError, RecursionError, OSError):
            return []
        out: List[Dict[str, Any]] = []
        for ev in parsed:
            try:
                out.append(ev.to_dict() if hasattr(ev, "to_dict") else dict(ev))
            except (TypeError, ValueError):  # pragma: no cover - defensive
                continue
        return out

    def ingest_event(self, event: Any) -> List[Dict[str, Any]]:
        """Ingest a single event from any source.

        Normalizes it, adds it to the shared buffer, and triggers detection
        when the batch threshold is reached. Returns any new alerts.
        """
        import json
        try:
            payload = json.dumps(event, default=str).encode("utf-8", "replace")
        except (TypeError, ValueError):
            self.errors += 1
            return []

        size_err = validate_event_payload_size(payload)
        if size_err:
            LOG.warning("Event rejected: %s", size_err)
            self.errors += 1
            return []

        normalized = self._normalize(event)
        if not normalized:
            self.errors += 1
            return []
        return self.ingest_normalized(normalized)

    def ingest_batch(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Ingest multiple raw events at once."""
        new_alerts: List[Dict[str, Any]] = []
        for ev in events:
            new_alerts.extend(self.ingest_event(ev))
        return new_alerts

    def ingest_normalized(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Buffer already-normalized event dicts (e.g. from a parsed log file)."""
        for ev in events or []:
            if not isinstance(ev, dict):
                continue
            with self._lock:
                self.events_ingested += 1
            self.buffer.put(ev)
        if self.buffer.size() >= self.batch_size:
            return self._flush()
        return []

    def ingest_file(
        self,
        path: str | Path,
        max_mb: float = 64,
        max_events: int = 10_000,
    ) -> List[Dict[str, Any]]:
        """Parse a discovered log file through the offline parser and buffer it.

        Refuses symlinks and oversized files before parsing, so a hostile drop
        folder cannot exhaust memory or escape its directory.
        """
        p = Path(path)
        try:
            if p.is_symlink() or not p.is_file():
                LOG.warning("FileWatcher rejected non-file/symlink: %s", p.name)
                self.errors += 1
                return []
            size_mb = p.stat().st_size / (1024 * 1024)
            if size_mb > max(1, float(max_mb)):
                LOG.warning("Skipping oversized file %s (%.1f MB)", p.name, size_mb)
                self.errors += 1
                return []
        except OSError as exc:
            LOG.warning("Cannot inspect %s: %s", p.name, exc)
            self.errors += 1
            return []

        parser = LogParser(max_input_mb=float(max_mb),
                           default_year=self._parser.default_year)
        try:
            parsed, stats = parser.parse_file(
                str(p), max_events=max(1, int(max_events))
            )
        except (OSError, ValueError) as exc:
            LOG.warning("Failed to parse %s: %s", p.name, exc)
            self.errors += 1
            return []
        if not stats.ok:
            LOG.warning("Partial parse of %s: %s", p.name, stats.error)
        events: List[Dict[str, Any]] = []
        for ev in parsed:
            try:
                events.append(ev.to_dict() if hasattr(ev, "to_dict") else dict(ev))
            except (TypeError, ValueError):  # pragma: no cover - defensive
                continue
        LOG.info("Ingested %d events from %s", len(events), p.name)
        return self.ingest_normalized(events)

    def _flush(self) -> List[Dict[str, Any]]:
        """Flush the buffer through detection. Returns new alerts."""
        batch = self.buffer.drain(max_events=self.batch_size)
        if not batch:
            return []

        try:
            run_detection_fn = self.engine.get("run_detection")
            if run_detection_fn is None:
                LOG.error("Engine missing run_detection function")
                self.errors += 1
                return []
            raw_alerts = run_detection_fn(
                batch,
                window_minutes=self.window_minutes,
                detection=self.detection_config,
            )
        except Exception:  # pragma: no cover - defensive
            LOG.exception("Streaming detection failed on batch of %d events", len(batch))
            self.errors += 1
            return []

        alerts: List[Dict[str, Any]] = []
        for raw in raw_alerts:
            alert = {
                "alert_type": str(raw.get("alert_type", "UNKNOWN")),
                "name": str(raw.get("name", "Untitled Alert")),
                "severity": str(raw.get("severity", "MEDIUM")),
                "confidence": int(raw.get("confidence", 0)),
                "description": str(raw.get("description", "")),
                "source_ip": raw.get("source_ip"),
                "username": raw.get("username"),
                "mitre_attack": raw.get("mitre_attack"),
                "timestamp": __import__("datetime").datetime.now(
                    __import__("datetime").timezone.utc
                ).isoformat(),
            }
            alerts.append(alert)

        with self._lock:
            self.alerts_produced += len(alerts)

        if self._alert_callback:
            try:
                self._alert_callback(alerts)
            except Exception:  # pragma: no cover - defensive
                LOG.exception("Alert callback error")
                self.errors += 1

        LOG.info(
            "StreamingManager: %d events -> %d alerts",
            len(batch), len(alerts),
        )
        return alerts

    def force_flush(self) -> List[Dict[str, Any]]:
        """Force a flush of the current buffer. Returns new alerts."""
        return self._flush()

    # ── Lifecycle ─────────────────────────────────────────────────

    def _flush_loop(self) -> None:
        """Periodically flush low-volume streams so alerts are not held until stop."""
        while not self._flush_stop.wait(self.flush_interval_sec):
            try:
                self._flush()
            except Exception:  # pragma: no cover - defensive
                LOG.exception("StreamingManager periodic flush failed")
                with self._lock:
                    self.errors += 1

    def start(self) -> None:
        """Start all registered sources and the detector."""
        if self.running:
            return
        self.running = True
        self._flush_stop.clear()
        self.detector.start()
        self._flush_thread = threading.Thread(
            target=self._flush_loop, daemon=True, name="cluestream-flush"
        )
        self._flush_thread.start()

        for source in self._sources:
            try:
                source.start()
            except Exception:  # pragma: no cover - defensive
                LOG.exception("Failed to start source %s", type(source).__name__)
                self.errors += 1

        LOG.info(
            "StreamingManager started: %d sources, buffer=%d",
            len(self._sources), self.buffer_size,
        )

    def stop(self) -> None:
        """Stop all sources and flush remaining events."""
        if not self.running:
            return
        self.running = False
        self._flush_stop.set()
        if self._flush_thread and self._flush_thread.is_alive():
            self._flush_thread.join(timeout=5.0)
        self._flush_thread = None

        # Flush remaining events first
        self._flush()

        for source in self._sources:
            try:
                source.stop()
            except Exception:  # pragma: no cover - defensive
                LOG.exception("Failed to stop source %s", type(source).__name__)
                self.errors += 1

        self.detector.stop()
        LOG.info("StreamingManager stopped")

    # ── Stats ─────────────────────────────────────────────────────

    def stats(self) -> Dict[str, Any]:
        """Return manager statistics."""
        with self._lock:
            return {
                "mode": self.mode.value,
                "running": self.running,
                "events_ingested": self.events_ingested,
                "alerts_produced": self.alerts_produced,
                "errors": self.errors,
                "buffer": self.buffer.stats(),
                "detector": self.detector.stats(),
                "sources": [s.stats() if hasattr(s, "stats") else {} for s in self._sources],
            }
