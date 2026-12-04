"""Graylog export adapter.

Accepts Graylog message exports (JSON/NDJSON or CSV).  In Graylog ``source``
commonly carries the host/IP and ``level`` carries the severity.
"""
from __future__ import annotations

from typing import Any, Dict, Mapping, Sequence

from . import normalize_file, normalize_record

VENDOR = "graylog"

FIELD_ALIASES: Dict[str, Sequence[str]] = {
    "timestamp": ("timestamp", "@timestamp", "event_timestamp", "time", "Time"),
    "source_ip": ("source", "source_ip", "src", "ip", "client_ip", "source_ip_addr"),
    "username": ("user", "username", "user_name", "account", "User", "data.user"),
    "hostname": ("source", "hostname", "host", "node", "gl2_source_node", "Computer"),
    "service": ("service", "facility", "input", "stream", "application", "source"),
    "event_type": ("event_type", "_cs_event_type", "message_type", "type", "event_definition"),
    "severity": ("level", "severity", "priority", "Severity", "Priority"),
    "dest_ip": ("destination_ip", "dest_ip", "dst", "dst_ip"),
    "port": ("port", "src_port", "dst_port"),
}


def map_record(record: Mapping) -> Dict[str, Any]:
    """Map a single Graylog record to the normalized schema."""
    return normalize_record(record, vendor=VENDOR, aliases=FIELD_ALIASES)


def adapt(source: Any, destination: Any) -> Dict[str, int]:
    """Convert a Graylog export file to a normalized JSONL file."""
    return normalize_file(source, destination, vendor=VENDOR, mapper=map_record)
