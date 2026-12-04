"""Wazuh / OSSEC export adapter.

Understands classic alert fields (``timestamp``, ``srcip``, ``agent.name``,
``rule.level``) and the ``data.*`` nested form emitted by newer JSON alerts.
"""
from __future__ import annotations

from typing import Any, Dict, Mapping, Sequence

from . import normalize_file, normalize_record

VENDOR = "wazuh"

FIELD_ALIASES: Dict[str, Sequence[str]] = {
    "timestamp": ("timestamp", "@timestamp", "Time", "date", "event_timestamp"),
    "source_ip": ("srcip", "data.srcip", "source_ip", "src", "data.source_ip", "ip", "client_ip"),
    "username": ("data.srcuser", "srcuser", "user", "username", "data.user", "User",
                 "data.dstuser", "Account"),
    "hostname": ("agent.name", "agent_name", "hostname", "host.name", "host", "agent",
                 "Computer", "data.hostname"),
    "service": ("program", "decoder.name", "service", "location", "rule.groups", "agent.id", "product"),
    "event_type": ("event_type", "_cs_event_type", "rule.description", "rule.id", "action", "type"),
    "severity": ("rule.level", "severity", "rule.severity", "level", "Priority"),
    "dest_ip": ("dstip", "data.dstip", "dest_ip", "dst_ip"),
    "port": ("srcport", "dstport", "data.srcport", "data.dstport", "port"),
}


def map_record(record: Mapping) -> Dict[str, Any]:
    """Map a single Wazuh record to the normalized schema."""
    return normalize_record(record, vendor=VENDOR, aliases=FIELD_ALIASES)


def adapt(source: Any, destination: Any) -> Dict[str, int]:
    """Convert a Wazuh export file to a normalized JSONL file."""
    return normalize_file(source, destination, vendor=VENDOR, mapper=map_record)
