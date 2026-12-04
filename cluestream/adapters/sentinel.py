"""Microsoft Sentinel / Azure Monitor export adapter.

Handles both Kusto-style PascalCase columns (``TimeGenerated``,
``SourceIP``, ``UserName``) and CSV exports produced by a saved query.
"""
from __future__ import annotations

from typing import Any, Dict, Mapping, Sequence

from . import normalize_file, normalize_record

VENDOR = "sentinel"

FIELD_ALIASES: Dict[str, Sequence[str]] = {
    "timestamp": ("TimeGenerated", "TimeGenerated [UTC]", "TimeGeneratedUTC", "timestamp",
                  "Time", "@timestamp", "LastModifiedTime"),
    "source_ip": ("SourceIP", "SourceIp", "source_ip", "ClientIP", "CallerIPAddress",
                  "RemoteIP", "IPAddress", "src", "src_ip"),
    "username": ("UserName", "TargetUserName", "username", "User", "Account", "UPN",
                 "user", "userPrincipalName"),
    "hostname": ("Computer", "ComputerName", "HostName", "hostname", "DeviceName",
                 "ResourceDisplayName", "host"),
    "service": ("SourceSystem", "TableName", "service", "Category", "OperationName", "ProductName"),
    "event_type": ("event_type", "_cs_event_type", "Activity", "OperationName", "Name", "EventType"),
    "severity": ("Severity", "AlertSeverity", "severity", "Level", "ThreatLevel"),
    "dest_ip": ("DestinationIP", "dest_ip", "dst_ip"),
    "port": ("SourcePort", "DestinationPort", "port"),
}


def map_record(record: Mapping) -> Dict[str, Any]:
    """Map a single Sentinel record to the normalized schema."""
    return normalize_record(record, vendor=VENDOR, aliases=FIELD_ALIASES)


def adapt(source: Any, destination: Any) -> Dict[str, int]:
    """Convert a Sentinel export file to a normalized JSONL file."""
    return normalize_file(source, destination, vendor=VENDOR, mapper=map_record)
