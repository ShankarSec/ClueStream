"""Windows Event Log XML (``<Events><Event>...``) and Sysmon XML parser.

Security: documents containing a DOCTYPE or ENTITY declaration are rejected outright, which removes both external-entity
(XXE) and entity-expansion ("billion laughs") attacks without needing a third-party dependency. Input size is bounded by
the caller. Nothing in here raises on malformed XML - it returns ``None`` instead.
"""
from __future__ import annotations

import re
# Documents containing DOCTYPE or ENTITY declarations are rejected before parsing (see parse_event_xml), so stdlib ElementTree is safe here.
import xml.etree.ElementTree as ET  # nosec B405
from typing import Dict, List, Optional

from .linefmt import _IP, _int, _rec, parse_any_ts

_UNSAFE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)", re.I)
MAX_XML_EVENTS = 1_000_000

_SYSMON_MAP = {
    "1": "process_creation", "3": "network_connection", "11": "file_created", "12": "registry_event",
    "13": "registry_event", "14": "registry_event", "22": "dns_event",
}
_SEC_MAP = {
    "4625": "authentication_failure", "4771": "authentication_failure", "4624": "authentication_success",
    "4720": "account_created", "4726": "account_deleted", "4728": "group_membership_change",
    "4732": "group_membership_change", "4756": "group_membership_change", "4698": "scheduled_task",
    "4702": "scheduled_task", "1102": "event_log_cleared", "517": "event_log_cleared", "4769": "kerberos_ticket_request",
    "4768": "kerberos_preauth", "4776": "ntlm_auth", "4648": "explicit_cred_logon", "4740": "account_lockout",
    "4688": "process_creation", "7045": "service_installed", "4697": "service_installed", "4104": "process_creation",
}


def looks_like_event_xml(text: str) -> bool:
    head = text[:4096]
    return "<Event" in head and ("<System" in text[:8192] or "<EventData" in text[:16384] or "<EventID" in text[:8192])


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _event_to_record(ev: ET.Element) -> Optional[Dict]:
    sysel = next((c for c in ev if _local(c.tag) == "System"), None)
    if sysel is None:
        return None
    sysd: Dict[str, str] = {}
    for c in sysel:
        name = _local(c.tag)
        if name == "Provider":
            sysd["Provider"] = c.get("Name", "")
        elif name == "TimeCreated":
            sysd["Time"] = c.get("SystemTime", "")
        elif name == "Execution":
            sysd["ProcessID"] = c.get("ProcessID", "")
        else:
            sysd[name] = (c.text or "").strip()
    data: Dict[str, str] = {}
    for c in ev:
        if _local(c.tag) in ("EventData", "UserData"):
            for d in c.iter():
                if _local(d.tag) == "Data":
                    nm = d.get("Name") or f"Data{len(data)}"
                    data[nm] = (d.text or "").strip()
                elif d is not c and len(d) == 0 and d.text and _local(d.tag) != "Data":
                    data[_local(d.tag)] = d.text.strip()
    eid = sysd.get("EventID", "")
    provider = sysd.get("Provider", "")
    ts = parse_any_ts(sysd.get("Time"))
    host = sysd.get("Computer") or None
    low = {k.lower(): v for k, v in data.items()}
    is_sysmon = "sysmon" in provider.lower()
    extra: Dict[str, object] = dict(low)
    extra.update(event_id=eid, event_code=eid, provider=provider)
    norm: Dict[str, object] = {}
    user = low.get("user") or low.get("targetusername") or low.get("subjectusername") or low.get("accountname")
    src = low.get("sourceip") or low.get("ipaddress") or low.get("sourcenetworkaddress")
    src = src if src and re.fullmatch(_IP, src) else None
    dst = low.get("destinationip")
    dst = dst if dst and re.fullmatch(_IP, dst) else None
    port = _int(low.get("destinationport"))
    if is_sysmon:
        et = _SYSMON_MAP.get(eid, f"sysmon_{eid}")
        extra["image"] = data.get("Image", "")
        extra["commandline"] = data.get("CommandLine", "")
        extra["command_line"] = data.get("CommandLine", "")
        extra["parent_image"] = data.get("ParentImage", "")
        if et == "dns_event":
            extra["domain"] = data.get("QueryName", "")
        fmt, service = "sysmon_xml", "sysmon"
    else:
        et = _SEC_MAP.get(eid, "windows_security")
        service = "active_directory" if eid in ("4768", "4769", "4771", "4776") else "windows_security"
        if eid == "4688":
            extra["image"] = data.get("NewProcessName", "")
            extra["commandline"] = data.get("CommandLine", "")
            extra["command_line"] = data.get("CommandLine", "")
            extra["parent_image"] = data.get("ParentProcessName", "")
        elif eid == "4104":
            extra["commandline"] = data.get("ScriptBlockText", "")
            extra["command_line"] = data.get("ScriptBlockText", "")
            extra["image"] = "powershell.exe"
        elif eid in ("7045", "4697"):
            extra["service_name"] = data.get("ServiceName", "")
            extra["image"] = data.get("ImagePath", "") or data.get("ServiceFileName", "")
        if eid == "4771":
            extra["kerberos_preauth_failed"] = True
        if eid == "4625":
            extra["logon_type"] = data.get("LogonType", "")
            norm["outcome"] = "failure"
        fmt = "windows_event_xml"
    try:
        raw = ET.tostring(ev, encoding="unicode")[:4000]
    except RecursionError:                      # absurdly nested element: keep the event, drop the display text
        raw = f"<Event> (EventID {eid}; too deeply nested to display)"
    rec = _rec(et, raw, ts=ts, src=src, dst=dst, port=port, user=user or None, host=host, service=service,
               extra=extra, norm=norm, fmt=fmt)
    if et == "process_creation":
        rec["norm"]["process_name"] = str(extra.get("image", "")).replace("\\", "/").rsplit("/", 1)[-1] or None
        rec["norm"]["command_line"] = extra.get("command_line") or None
        rec["norm"]["parent_process"] = extra.get("parent_image") or None
    return rec


def parse_event_xml(text: str) -> Optional[List[Dict]]:
    """Parse an XML export of Windows / Sysmon events into records, or None if it is not (safe) event XML."""
    if _UNSAFE.search(text):
        return None
    try:
        # _UNSAFE check above rejects DTDs and entities: no XXE, no entity expansion.
        root = ET.fromstring(text)  # nosec B314
    except (ET.ParseError, ValueError, RecursionError):
        return None
    try:
        events = [root] if _local(root.tag) == "Event" else [e for e in root.iter() if _local(e.tag) == "Event"]
    except RecursionError:
        return None
    out: List[Dict] = []
    for ev in events[:MAX_XML_EVENTS]:
        try:
            rec = _event_to_record(ev)
        except (RecursionError, ValueError, TypeError):
            continue
        if rec:
            out.append(rec)
    return out or None
