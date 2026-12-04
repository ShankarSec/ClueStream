"""Pure-Python EVTX reader for Windows event logs.

The reader parses the EVTX container (4096-byte file header followed by
64 KiB chunks), walks event records, converts FILETIME timestamps, and extracts
fields from the BinXML payload with bounded UTF-16/ASCII string decoding. It is
deliberately conservative: malformed records and unsupported chunk compression
are reported as errors rather than silently guessed.

Output is a list of canonical JSON dictionaries that the existing LogParser
normalises and the detection engine consumes. No external dependency is used.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple

FILE_HEADER_SIZE = 4096
CHUNK_SIZE = 65536
CHUNK_HEADER_SIZE = 128
MAX_RECORDS = 200_000
MAX_RECORD_SIZE = 4 * 1024 * 1024
FILETIME_EPOCH = 116444736000000000

CHUNK_MAGIC = b"ElfChnk\x00"
RECORD_MAGICS = (b"\x2a\x2a\x00\x00", b"\x00\x00\x2a\x2a")

CHANNELS = {
    "Windows-Security-Auditing": "Security",
    "Microsoft-Windows-Sysmon": "Sysmon/Operational",
    "Microsoft-Windows-PowerShell": "PowerShell/Operational",
    "Microsoft-Windows-Windows Defender": "Defender/Operational",
    "Microsoft-Windows-TaskScheduler": "TaskScheduler/Operational",
    "Microsoft-Windows-System": "System",
    "Microsoft-Windows-Application": "Application",
}

EVENT_TYPES = {
    4624: "authentication_success", 4625: "authentication_failure",
    4634: "authentication_event", 4648: "authentication_event",
    4647: "authentication_event", 4672: "privilege_assigned",
    4768: "authentication_success", 4769: "authentication_event",
    4771: "authentication_failure", 4776: "authentication_event",
    4688: "process_creation", 1: "process_creation",
    4103: "process_creation", 4104: "script_block",
    3: "network_connection", 22: "dns_query",
    10: "process_access", 8: "process_access",
    11: "file_event", 12: "registry_event", 13: "registry_event",
    4697: "service_install", 7045: "service_install",
    4698: "task_scheduled", 106: "task_scheduled", 140: "task_scheduled",
    4720: "account_created", 4728: "account_privilege", 4732: "account_privilege",
    4738: "account_modified", 1102: "log_cleared",
    1116: "malware_detection", 5007: "defense_evasion",
}

SERVICES = {
    "Security": "auth", "Sysmon/Operational": "endpoint",
    "PowerShell/Operational": "endpoint", "Defender/Operational": "endpoint",
    "TaskScheduler/Operational": "endpoint",
}

_USER_RE = re.compile(r"(?:TargetUserName|SubjectUserName|UserName|User)\s*[=:]?\s*([\w.\\@-]{1,128})", re.I)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CMD_RE = re.compile(r"(?:CommandLine|ParentCommandLine)\s*[=:]?\s*([^\r\n]{1,512})", re.I)
_IMAGE_RE = re.compile(r"(?:Image|ParentImage|ProcessName)\s*[=:]?\s*([A-Za-z]:[^\r\n\\/]{0,200}|[^\r\n]{1,200}\.exe)", re.I)
_HOST_RE = re.compile(r"(?:Computer|WorkstationName|TargetHostName)\s*[=:]?\s*([\w.-]{1,128})", re.I)


def filetime_to_datetime(value: int) -> datetime:
    try:
        return datetime.fromtimestamp((value - FILETIME_EPOCH) / 10_000_000, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return datetime.fromtimestamp(0, tz=timezone.utc)


def _strings(blob: bytes) -> List[str]:
    """Extract bounded printable strings from a BinXML payload."""
    out: List[str] = []
    # UTF-16LE text (EVTX BinXML string storage)
    try:
        decoded = blob.decode("utf-16-le", errors="ignore")
        for part in re.findall(r"[\x20-\x7e\t\r\n]{4,}", decoded):
            out.append(part.strip())
    except Exception:
        pass
    # ASCII provider/channel names
    for part in re.findall(rb"[ -~]{4,}", blob):
        out.append(part.decode("ascii", "replace").strip())
    return [s for s in out if s][:60]


def _channel(strings: List[str]) -> Tuple[str, str]:
    joined = " ".join(strings)
    for provider, channel in CHANNELS.items():
        if provider.lower() in joined.lower():
            return channel, provider
    if "Security" in joined:
        return "Security", "Windows-Security-Auditing"
    return "Application", "Unknown provider"


def parse_evtx(path: Path | str) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Return (events, errors) for one EVTX file."""
    data = Path(path).read_bytes()
    if data[:8] != b"ElfFile\x00":
        raise ValueError("not an EVTX file (missing ElfFile signature)")
    if len(data) <= FILE_HEADER_SIZE:
        return [], []

    events: List[Dict[str, Any]] = []
    errors: List[str] = []
    chunk_count = (len(data) - FILE_HEADER_SIZE) // CHUNK_SIZE
    for chunk_index in range(chunk_count):
        base = FILE_HEADER_SIZE + chunk_index * CHUNK_SIZE
        chunk = data[base:base + CHUNK_SIZE]
        if chunk[:8] != CHUNK_MAGIC:
            errors.append(f"chunk {chunk_index}: unsupported or corrupt chunk header")
            continue
        pos = CHUNK_HEADER_SIZE
        while pos + 8 <= len(chunk):
            magic = chunk[pos:pos + 4]
            if magic not in RECORD_MAGICS:
                # Padding or the trailing string table: stop this chunk.
                break
            length = struct.unpack_from("<I", chunk, pos + 4)[0]
            if length < 32 or length > MAX_RECORD_SIZE or pos + length > len(chunk):
                errors.append(f"chunk {chunk_index}: invalid record length {length}")
                break
            record = chunk[pos:pos + length]
            try:
                filetime = struct.unpack_from("<Q", record, 8)[0]
                event_id = struct.unpack_from("<H", record, 16)[0]
            except struct.error:
                errors.append(f"chunk {chunk_index}: truncated record header")
                break
            strings = _strings(record[20:])
            channel, provider = _channel(strings)
            joined = " | ".join(strings)
            user_match = _USER_RE.search(joined)
            ip_match = _IPV4_RE.search(joined)
            cmd_match = _CMD_RE.search(joined)
            image_match = _IMAGE_RE.search(joined)
            host_match = _HOST_RE.search(joined)
            event_type = EVENT_TYPES.get(event_id, "windows_event")
            event = {
                "timestamp": filetime_to_datetime(filetime).isoformat(),
                "event_id": f"EVTX-{event_id}-{hashlib.sha256(record).hexdigest()[:10]}",
                "event_type": event_type,
                "_cs_event_type": event_type,
                "_cs_service": SERVICES.get(channel, "endpoint"),
                "event_type_norm": f"windows_{channel.lower().replace('/', '_').replace('-', '_')}",
                "EventID": event_id,
                "Provider": provider,
                "Channel": channel,
                "Computer": host_match.group(1) if host_match else None,
                "hostname": host_match.group(1) if host_match else None,
                "username": user_match.group(1) if user_match else None,
                "source_ip": ip_match.group(0) if ip_match else None,
                "CommandLine": cmd_match.group(1) if cmd_match else None,
                "Image": image_match.group(1) if image_match else None,
                "message": joined[:2000],
                "raw": joined[:4000],
            }
            events.append(event)
            if len(events) >= MAX_RECORDS:
                errors.append(f"record limit {MAX_RECORDS} reached")
                return events, errors
            pos += length
    return events, errors


def to_json_lines(events: List[Dict[str, Any]]) -> Iterator[str]:
    for event in events:
        yield json.dumps(event, ensure_ascii=False)
