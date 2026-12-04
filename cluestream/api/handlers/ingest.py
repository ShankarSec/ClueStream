"""Handler for POST /api/v1/logs — forwarder/agent log ingestion.

Unlike ``/api/v1/analyze`` (which expects already-normalized event dicts),
this endpoint accepts vendor-shaped records from Winlogbeat, Filebeat,
rsyslog/omhttp, Fluent Bit or a plain array of raw log lines. It normalizes
them through the same ``LogParser`` used for offline files, runs detection,
and persists only results (alerts and alert-linked IOCs).
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Tuple

from ...ingestion import LogParser
from ._engine import run_detection
from ._persist import persist_results

LOG = logging.getLogger(__name__)

__all__ = ["handle_ingest", "MAX_BATCH_EVENTS"]

MAX_BATCH_EVENTS = 10_000
_MAX_ALERTS_IN_RESPONSE = 50


def _extract_items(body: Any) -> List[Any]:
    """Accept an array, an ``events`` wrapper, or a single event object."""
    if isinstance(body, list):
        return body
    if not isinstance(body, dict):
        return []
    for key in ("events", "logs", "records"):
        value = body.get(key)
        if isinstance(value, list):
            return value
    if isinstance(body.get("event"), dict):
        return [body["event"]]
    known = ("event_type", "_cs_event_type", "EventID", "EventCode",
             "message", "msg", "raw", "@timestamp", "timestamp")
    if any(k in body for k in known):
        return [body]
    return []


def _to_events(items: List[Any], parser: LogParser, source: str) -> Tuple[List[Dict[str, Any]], int]:
    """Normalize raw items into detection-ready dicts; return (events, rejected)."""
    events: List[Dict[str, Any]] = []
    rejected = 0
    for item in items[:MAX_BATCH_EVENTS]:
        try:
            if isinstance(item, str):
                parsed, _stats = parser.parse_text(item, source)
            elif isinstance(item, dict):
                parsed = parser.parse_event_dict(item, source)
                # A forwarder may ship a raw log line inside `message`.
                if parsed and parsed[0].event_type in ("json_event", "unknown"):
                    message = item.get("message") or item.get("msg")
                    if isinstance(message, str) and message.strip():
                        text_events, _stats = parser.parse_text(message, source)
                        if text_events and text_events[0].event_type not in (
                            "json_event", "unknown"
                        ):
                            parsed = text_events
            else:
                parsed = []
        except (ValueError, TypeError, RecursionError):
            parsed = []
        if not parsed:
            rejected += 1
            continue
        for ev in parsed:
            try:
                events.append(ev.to_dict() if hasattr(ev, "to_dict") else dict(ev))
            except (TypeError, ValueError):  # pragma: no cover - defensive
                rejected += 1
            if len(events) >= MAX_BATCH_EVENTS:
                return events, rejected
    return events, rejected


def handle_ingest(
    body: Any,
    engine: Any,
    storage: Any = None,
    parser: Any = None,
) -> Tuple[Dict[str, Any], int]:
    """Ingest, detect and persist a forwarder batch.

    Returns ``(response, status_code)``. Storage is mandatory: an ingest that
    cannot persist its findings must fail closed rather than silently discard
    them.
    """
    if storage is None:
        return {"error": "Storage not available", "status": 503}, 503

    items = _extract_items(body)
    if not items:
        return {"error": "No events provided", "status": 400}, 400
    if len(items) > MAX_BATCH_EVENTS:
        return {
            "error": f"Too many events in one batch (max {MAX_BATCH_EVENTS})",
            "status": 413,
        }, 413

    source = str(body.get("source") or "<http>")[:200] if isinstance(body, dict) else "<http>"
    detection = body.get("detection") if isinstance(body, dict) else None
    parser = parser or LogParser()
    events, rejected = _to_events(items, parser, source)
    if not events:
        return {"error": "No recognizable events in batch", "status": 400}, 400

    try:
        alerts = run_detection(
            engine, events,
            detection=detection if isinstance(detection, dict) else None,
        )
    except Exception as exc:  # pragma: no cover - defensive
        LOG.exception("Ingest detection failed")
        return {"error": f"Detection failed: {exc}", "status": 500}, 500

    counts = persist_results(events, alerts, storage)
    return {
        "status": "ok",
        "events_ingested": len(events),
        "events_rejected": rejected,
        "alert_count": len(alerts),
        "alerts": alerts[:_MAX_ALERTS_IN_RESPONSE],
        "persisted": True,
        **counts,
    }, 200
