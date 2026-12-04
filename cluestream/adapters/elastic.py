"""Elastic Stack (Elasticsearch / Kibana / Beats) export adapter.

Both flat exports and ECS-style nested objects (``source.ip``, ``user.name``,
``host.name``, ``log.level``) are understood.
"""
from __future__ import annotations

from typing import Any, Dict, Mapping, Sequence

from . import normalize_file, normalize_record

VENDOR = "elastic"

FIELD_ALIASES: Dict[str, Sequence[str]] = {
    "timestamp": ("@timestamp", "timestamp", "event.time", "event.created", "time", "read_time"),
    "source_ip": ("source.ip", "source_ip", "client.ip", "source.address", "ip", "src", "src_ip"),
    "username": ("user.name", "user.email", "username", "user", "client.user.name", "User"),
    "hostname": ("host.name", "host.hostname", "hostname", "host", "computer_name", "ComputerName"),
    "service": ("service.name", "service", "event.dataset", "event.provider", "agent.name", "log.source", "index"),
    "event_type": ("event.action", "event_type", "event.type", "event.category", "type"),
    "severity": ("log.level", "event.severity", "severity", "level", "Priority"),
    "dest_ip": ("destination.ip", "dest_ip", "dst_ip", "destination.address"),
    "port": ("source.port", "destination.port", "port", "client.port", "server.port"),
}


def map_record(record: Mapping) -> Dict[str, Any]:
    """Map a single Elastic record to the normalized schema."""
    return normalize_record(record, vendor=VENDOR, aliases=FIELD_ALIASES)


def adapt(source: Any, destination: Any) -> Dict[str, int]:
    """Convert an Elastic export file to a normalized JSONL file."""
    return normalize_file(source, destination, vendor=VENDOR, mapper=map_record)
