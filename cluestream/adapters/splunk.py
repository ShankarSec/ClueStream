"""Splunk export adapter.

Accepts Splunk-style JSON/NDJSON or CSV exports.  Field aliases cover the
classic ``_time`` / ``src`` / ``user`` spelling as well as the more descriptive
variants used by saved searches and the Splunk REST API.
"""
from __future__ import annotations

from typing import Any, Dict, Mapping, Sequence

from . import normalize_file, normalize_record

VENDOR = "splunk"

FIELD_ALIASES: Dict[str, Sequence[str]] = {
    "timestamp": ("_time", "timestamp", "time", "eventtime", "EventTime", "_indextime", "date"),
    "source_ip": ("src", "src_ip", "source_ip", "source", "ip", "client_ip", "srcip", "remote_addr"),
    "username": ("user", "username", "user_name", "uid", "account", "User", "srcuser"),
    "hostname": ("host", "hostname", "computer", "ComputerName", "host_name", "srv"),
    "service": ("sourcetype", "service", "source", "app", "index", "product"),
    "event_type": ("event_type", "_cs_event_type", "eventtype", "EventType", "sourcetype"),
    "severity": ("severity", "level", "log_level", "Priority", "Severity", "priority"),
    "dest_ip": ("dest", "dst", "dest_ip", "dst_ip", "destination_ip"),
    "port": ("port", "src_port", "dest_port", "dpt", "sport"),
}


def map_record(record: Mapping) -> Dict[str, Any]:
    """Map a single Splunk record to the normalized schema."""
    return normalize_record(record, vendor=VENDOR, aliases=FIELD_ALIASES)


def adapt(source: Any, destination: Any) -> Dict[str, int]:
    """Convert a Splunk export file to a normalized JSONL file."""
    return normalize_file(source, destination, vendor=VENDOR, mapper=map_record)
