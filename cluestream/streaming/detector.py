"""Streaming detection wrapper for ClueStream live mode (Phase 4).

Runs detection on events as they arrive from streaming ingestion sources.
Batches events and runs the full detection pipeline incrementally,
producing alerts in near real-time.
"""
from __future__ import annotations

import logging
import threading
from collections import deque
from typing import Any, Deque, Dict, List, Optional

from ..detections import run_all_detections
from ..mode import OperationMode, is_live

LOG = logging.getLogger(__name__)

__all__ = [
    "StreamingDetector",
    "StreamingAlert",
]


class StreamingAlert:
    """A detection alert produced by the streaming detector."""

    def __init__(
        self,
        alert_type: str,
        name: str,
        severity: str,
        confidence: int,
        description: str,
        source_ip: Optional[str] = None,
        username: Optional[str] = None,
        source_event: Optional[Dict[str, Any]] = None,
        mitre_attack: Optional[str] = None,
    ):
        self.alert_type = alert_type
        self.name = name
        self.severity = severity
        self.confidence = confidence
        self.description = description
        self.source_ip = source_ip
        self.username = username
        self.source_event = source_event
        self.mitre_attack = mitre_attack
        self.timestamp = __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc
        ).isoformat()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "alert_type": self.alert_type,
            "name": self.name,
            "severity": self.severity,
            "confidence": self.confidence,
            "description": self.description,
            "source_ip": self.source_ip,
            "username": self.username,
            "mitre_attack": self.mitre_attack,
            "timestamp": self.timestamp,
            "source_event": self.source_event,
        }


class StreamingDetector:
    """Runs detection on streaming events in small batches.

    Events are buffered and flushed to the detection pipeline when either
    the batch size is reached or a flush interval elapses. All alerts
    are collected and can be retrieved via get_alerts().
    """

    def __init__(
        self,
        batch_size: int = 100,
        flush_interval_sec: float = 5.0,
        window_minutes: int = 10,
        detection_config: Optional[Dict[str, Any]] = None,
        mode: OperationMode = OperationMode.OFFLINE,
    ):
        if not is_live(mode):
            LOG.warning(
                "StreamingDetector created in non-live mode (%s); "
                "detection will not run until mode is live/hybrid",
                mode.value,
            )
        self.mode = mode
        self.batch_size = max(1, batch_size)
        self.flush_interval_sec = max(0.1, flush_interval_sec)
        self.window_minutes = max(1, window_minutes)
        self.detection_config = detection_config or {}

        self._buffer: Deque[Dict[str, Any]] = deque(maxlen=batch_size * 10)
        self._lock = threading.Lock()
        self._alerts: List[StreamingAlert] = []
        self._alerts_lock = threading.Lock()
        self._event_count = 0
        self._flush_count = 0
        self._last_flush = 0.0
        self._running = False

    def ingest_event(self, event: Dict[str, Any]) -> List[StreamingAlert]:
        """Ingest a single event and return any new alerts.

        The event is added to the buffer. If the buffer reaches
        batch_size, detection runs immediately and new alerts are
        returned.
        """
        if not is_live(self.mode):
            return []

        with self._lock:
            self._buffer.append(event)
            self._event_count += 1
            should_flush = len(self._buffer) >= self.batch_size

        if should_flush:
            return self._flush_locked()

        return []

    def ingest_batch(self, events: List[Dict[str, Any]]) -> List[StreamingAlert]:
        """Ingest multiple events and return any new alerts."""
        if not is_live(self.mode):
            return []

        new_alerts: List[StreamingAlert] = []
        with self._lock:
            for ev in events:
                self._buffer.append(ev)
                self._event_count += 1
            should_flush = len(self._buffer) >= self.batch_size

        if should_flush:
            new_alerts = self._flush_locked()

        return new_alerts

    def _flush_locked(self) -> List[StreamingAlert]:
        """Run detection on the current buffer and clear it.

        Must be called with self._lock NOT held (it acquires it briefly
        to swap buffers). Returns new alerts.
        """
        import time

        now = time.time()
        if now - self._last_flush < 0.1 and len(self._buffer) < self.batch_size:
            # Throttle rapid flushes
            return []

        with self._lock:
            batch = list(self._buffer)
            self._buffer.clear()
            self._last_flush = now

        if not batch:
            return []

        self._flush_count += 1
        try:
            raw_alerts = run_all_detections(
                batch,
                window_minutes=self.window_minutes,
                detection=self.detection_config,
            )
        except Exception:  # pragma: no cover - defensive
            LOG.exception("Streaming detection failed on batch of %d events", len(batch))
            return []

        new_alerts: List[StreamingAlert] = []
        for raw in raw_alerts:
            alert = StreamingAlert(
                alert_type=str(raw.get("alert_type", "UNKNOWN")),
                name=str(raw.get("name", "Untitled Alert")),
                severity=str(raw.get("severity", "MEDIUM")),
                confidence=int(raw.get("confidence", 0)),
                description=str(raw.get("description", "")),
                source_ip=raw.get("source_ip"),
                username=raw.get("username"),
                source_event=raw.get("evidence_events", [{}])[0]
                if raw.get("evidence_events")
                else None,
                mitre_attack=raw.get("mitre_attack"),
            )
            new_alerts.append(alert)

        with self._alerts_lock:
            self._alerts.extend(new_alerts)

        LOG.info(
            "Streaming detection: %d events -> %d alerts (flush #%d)",
            len(batch), len(new_alerts), self._flush_count,
        )
        return new_alerts

    def flush(self) -> List[StreamingAlert]:
        """Force a flush of the current buffer. Returns new alerts."""
        return self._flush_locked()

    def get_alerts(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """Retrieve all alerts collected so far.

        Args:
            limit: Maximum number of most recent alerts to return.

        Returns:
            List of alert dicts, newest first.
        """
        with self._alerts_lock:
            alerts = list(self._alerts)
        alerts.sort(key=lambda a: a.timestamp, reverse=True)
        if limit is not None:
            alerts = alerts[:limit]
        return [a.to_dict() for a in alerts]

    def clear_alerts(self) -> int:
        """Clear all collected alerts. Returns the number cleared."""
        with self._alerts_lock:
            count = len(self._alerts)
            self._alerts.clear()
        return count

    def stats(self) -> Dict[str, Any]:
        """Return detector statistics."""
        with self._lock:
            buffer_size = len(self._buffer)
            event_count = self._event_count
        with self._alerts_lock:
            alert_count = len(self._alerts)
        return {
            "mode": self.mode.value,
            "buffer_size": buffer_size,
            "events_processed": event_count,
            "flushes": self._flush_count,
            "alerts_collected": alert_count,
            "is_live": is_live(self.mode),
        }

    def start(self) -> None:
        """Mark the detector as running."""
        self._running = True

    def stop(self) -> None:
        """Mark the detector as stopped and flush remaining events."""
        self._running = False
        self.flush()
