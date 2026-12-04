"""Pure-Python PCAP / PCAP-NG reader with protocol metadata extraction.

No packet-capture library is required. The reader parses link-layer frames,
IPv4/IPv6, TCP/UDP, and extracts DNS, HTTP, TLS SNI, SMB, LDAP, RDP, Kerberos,
NTLM and file-transfer indicators. Each packet becomes a canonical event that
the ClueStream LogParser normalises and the detection/correlation engines use.
"""

from __future__ import annotations

import hashlib
import json
import struct
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

MAX_PACKETS = 100_000
MAX_SNAPSHOT = 262_144
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA"}
SMB1_SIG = b"\xffSMB"
SMB2_SIG = b"\xfeSMB"

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}


def _ts(seconds: int, fraction: int, nanoseconds: bool) -> str:
    divisor = 1_000_000_000 if nanoseconds else 1_000_000
    try:
        return datetime.fromtimestamp(seconds + fraction / divisor, tz=timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        return datetime.fromtimestamp(0, tz=timezone.utc).isoformat()


def _link_name(linktype: int) -> str:
    return {0: "null", 1: "ethernet", 101: "raw_ip", 113: "linux_sll", 276: "linux_sll2"}.get(linktype, f"linktype_{linktype}")


def _decode_ip(ip_frame: bytes, offset: int) -> Optional[Tuple[int, int, bytes, int]]:
    """Return (protocol, absolute_ip_offset, l4_payload, ip_version)."""
    if not ip_frame:
        return None
    version = ip_frame[0] >> 4
    if version == 4:
        if len(ip_frame) < 20:
            return None
        ihl = (ip_frame[0] & 0x0f) * 4
        if ihl < 20 or ihl > len(ip_frame):
            return None
        return ip_frame[9], offset, ip_frame[ihl:], 4
    if version == 6:
        if len(ip_frame) < 40:
            return None
        return ip_frame[6], offset, ip_frame[40:], 6
    return None


def _ip_packet(frame: bytes, linktype: int) -> Optional[Tuple[int, int, bytes, int]]:
    """Return (protocol, absolute_ip_offset, l4_payload, ip_version)."""
    if linktype == 1:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack_from("!H", frame, 12)[0]
        offset = 14
        while ethertype in (0x8100, 0x88a8) and len(frame) >= offset + 4:
            ethertype = struct.unpack_from("!H", frame, offset + 2)[0]
            offset += 4
        if ethertype not in (0x0800, 0x86dd):
            return None
        return _decode_ip(frame[offset:], offset)
    if linktype == 101:
        return _decode_ip(frame, 0)
    if linktype == 113:
        if len(frame) < 16:
            return None
        ethertype = struct.unpack_from("!H", frame, 14)[0]
        if ethertype not in (0x0800, 0x86dd):
            return None
        return _decode_ip(frame[16:], 16)
    if linktype == 276:
        if len(frame) < 20:
            return None
        ethertype = struct.unpack_from("!H", frame, 0)[0]
        if ethertype not in (0x0800, 0x86dd):
            return None
        return _decode_ip(frame[20:], 20)
    return None


def _dns_name(payload: bytes, start: int) -> Tuple[str, int]:
    labels, pos, jumps = [], start, 0
    while pos < len(payload) and jumps < 64:
        length = payload[pos]
        if length == 0:
            return ".".join(labels), pos + 1
        if length & 0xc0 == 0xc0:
            if pos + 1 >= len(payload):
                break
            pointer = ((length & 0x3f) << 8) | payload[pos + 1]
            pos = pointer
            jumps += 1
            continue
        if length > 63 or pos + 1 + length > len(payload):
            break
        labels.append(payload[pos + 1:pos + 1 + length].decode("utf-8", "replace"))
        pos += 1 + length
    return ".".join(labels), pos


def _parse_dns(payload: bytes) -> Dict[str, Any]:
    result: Dict[str, Any] = {"dns": True}
    if len(payload) < 12:
        return result
    qdcount = struct.unpack_from("!H", payload, 4)[0]
    name, pos = _dns_name(payload, 12)
    if name:
        result["dns_query"] = name
        result["domain"] = name
    if pos + 4 <= len(payload) and qdcount:
        qtype = struct.unpack_from("!H", payload, pos)[0]
        result["dns_type"] = DNS_TYPES.get(qtype, str(qtype))
    flags = struct.unpack_from("!H", payload, 2)[0]
    result["dns_response"] = bool(flags & 0x8000)
    result["dns_rcode"] = flags & 0x000f
    return result


def _parse_http(payload: bytes) -> Dict[str, Any]:
    text = payload[:4096].decode("latin-1", "replace")
    lines = text.split("\r\n")
    result: Dict[str, Any] = {"http": True}
    if not lines:
        return result
    parts = lines[0].split(" ")
    if parts[0].upper() in {"GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH"}:
        result["http_method"] = parts[0].upper()
        result["http_path"] = parts[1][:500] if len(parts) > 1 else ""
    elif parts[0].startswith("HTTP/"):
        result["http_status"] = parts[1] if len(parts) > 1 else ""
    for line in lines[1:30]:
        lower = line.lower()
        if lower.startswith("host:"):
            result["http_host"] = line.split(":", 1)[1].strip()[:300]
        elif lower.startswith("user-agent:"):
            result["user_agent"] = line.split(":", 1)[1].strip()[:300]
    if result.get("http_method"):
        result["request"] = f"{result['http_method']} {result.get('http_path', '')}"
    return result


def _parse_tls(payload: bytes) -> Dict[str, Any]:
    result: Dict[str, Any] = {"tls": True}
    if len(payload) < 5 or payload[0] != 22:
        return result
    hs = payload[5:]
    if len(hs) < 6 or hs[0] != 1:
        return result
    # ClientHello: type(1) len(3) version(2) random(32) session_len(1)
    pos = 4 + 2 + 32
    if pos >= len(hs):
        return result
    pos += 1 + hs[pos]
    if pos + 2 > len(hs):
        return result
    pos += 2 + struct.unpack_from("!H", hs, pos)[0]  # cipher suites
    if pos >= len(hs):
        return result
    pos += 1 + hs[pos]  # compression methods
    if pos + 2 > len(hs):
        return result
    ext_len = struct.unpack_from("!H", hs, pos)[0]
    pos += 2
    end = min(len(hs), pos + ext_len)
    while pos + 4 <= end:
        ext_type = struct.unpack_from("!H", hs, pos)[0]
        ext_size = struct.unpack_from("!H", hs, pos + 2)[0]
        pos += 4
        if ext_type == 0 and ext_size >= 5 and pos + 5 <= end:
            name_len = struct.unpack_from("!H", hs, pos + 3)[0]
            host = hs[pos + 5:pos + 5 + min(name_len, 256)].decode("utf-8", "replace")
            result["tls_sni"] = host
            break
        pos += ext_size
    return result


def _app_metadata(proto: int, sport: int, dport: int, payload: bytes) -> Dict[str, Any]:
    meta: Dict[str, Any] = {}
    if not payload:
        return meta
    if 53 in (sport, dport) and proto == 17:
        meta.update(_parse_dns(payload))
    if dport in (80, 8080, 8000, 8888) or sport in (80, 8080, 8000, 8888):
        meta.update(_parse_http(payload))
    if 443 in (sport, dport) or 8443 in (sport, dport):
        meta.update(_parse_tls(payload))
    if payload[:4] in (SMB1_SIG, SMB2_SIG) or 445 in (sport, dport) or 139 in (sport, dport):
        meta["smb"] = True
        if payload[:4] == SMB1_SIG and len(payload) > 4:
            meta["smb_command"] = str(payload[4])
        elif payload[:4] == SMB2_SIG and len(payload) > 14:
            command = struct.unpack_from("<H", payload, 12)[0]
            meta["smb_command"] = str(command)
            if command == 8:
                meta["file_transfer"] = "smb_write"
    if 389 in (sport, dport) or 636 in (sport, dport):
        meta["ldap"] = True
        if b"\x63" in payload[:16]:
            meta["ldap_operation"] = "searchRequest"
    if 3389 in (sport, dport) and (payload[0] in (0xe3, 0xe2) or b"RDP" in payload[:32]):
        meta["rdp"] = True
    if 88 in (sport, dport) and payload[0] in (0x6a, 0x6e, 0x7e):
        meta["kerberos"] = True
    if b"NTLMSSP\x00" in payload[:64]:
        meta["ntlm"] = True
        if len(payload) > 12:
            meta["ntlm_message_type"] = str(struct.unpack_from("<I", payload, 8)[0])
    if 21 in (sport, dport):
        text = payload[:256].decode("latin-1", "replace").upper()
        for command in ("USER", "PASS", "RETR", "STOR", "LIST", "CWD"):
            if text.startswith(command):
                meta["ftp_command"] = command
                if command == "STOR":
                    meta["file_transfer"] = "ftp_upload"
                break
    if 20 in (sport, dport) and len(payload) > 100:
        meta["file_transfer"] = "ftp_data"
    if meta.get("http_method") in ("POST", "PUT") and len(payload) > 512:
        meta["file_transfer"] = "http_upload"
    return meta


def decode_packet(timestamp: str, frame: bytes, linktype: int, source: str, index: int) -> Optional[Dict[str, Any]]:
    parsed = _ip_packet(frame, linktype)
    if not parsed:
        return None
    proto, ip_start, transport, version = parsed
    src_ip = dst_ip = None
    if version == 4:
        src_ip = ".".join(str(b) for b in frame[ip_start + 12:ip_start + 16])
        dst_ip = ".".join(str(b) for b in frame[ip_start + 16:ip_start + 20])
    elif version == 6:
        src_ip = ":".join(f"{frame[ip_start+i]:02x}{frame[ip_start+i+1]:02x}" for i in range(8, 24, 2))
        dst_ip = ":".join(f"{frame[ip_start+i]:02x}{frame[ip_start+i+1]:02x}" for i in range(24, 40, 2))

    sport = dport = None
    app_payload = b""
    event_type = "network_flow"
    if proto == 6 and len(transport) >= 20:
        sport, dport = struct.unpack_from("!HH", transport, 0)
        offset = (transport[12] >> 4) * 4
        app_payload = transport[offset:min(len(transport), offset + MAX_SNAPSHOT)]
        event_type = "tcp_flow"
    elif proto == 17 and len(transport) >= 8:
        sport, dport = struct.unpack_from("!HH", transport, 0)
        app_payload = transport[8:min(len(transport), 8 + MAX_SNAPSHOT)]
        event_type = "udp_flow"
    elif proto == 1:
        event_type = "icmp_flow"

    meta = _app_metadata(proto, sport or 0, dport or 0, app_payload)
    if meta.get("dns_query"):
        event_type = "dns_query"
    elif meta.get("http_method") or meta.get("http_status"):
        event_type = "http_request"
    elif meta.get("tls_sni"):
        event_type = "tls_client_hello"
    elif meta.get("smb"):
        event_type = "smb_session"
    elif meta.get("ldap"):
        event_type = "ldap_query"
    elif meta.get("rdp"):
        event_type = "rdp_session"
    elif meta.get("kerberos"):
        event_type = "kerberos_auth"
    elif meta.get("ntlm"):
        event_type = "ntlm_auth"

    event: Dict[str, Any] = {
        "timestamp": timestamp,
        "event_id": f"PKT-{hashlib.sha256(frame[:512]).hexdigest()[:10]}-{index}",
        "event_type": event_type,
        "_cs_event_type": event_type,
        "_cs_service": "network",
        "_cs_source": "pcap",
        "source_ip": src_ip,
        "dest_ip": dst_ip,
        "source_port": sport,
        "dest_port": dport,
        "network_protocol": {1: "icmp", 6: "tcp", 17: "udp"}.get(proto, str(proto)),
        "packet_length": len(frame),
        "raw": f"{src_ip or '?'} -> {dst_ip or '?'} proto {proto} sport {sport} dport {dport}",
    }
    event.update(meta)
    return event


def _pcap_events(data: bytes, source: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    if len(data) < 24:
        raise ValueError("PCAP file is too short")
    magic = data[:4]
    if magic not in PCAP_MAGICS:
        raise ValueError("not a PCAP file (unknown magic)")
    endian, nanoseconds = PCAP_MAGICS[magic]
    linktype = struct.unpack_from(endian + "I", data, 20)[0]
    events, errors = [], []
    pos = 24
    index = 0
    while pos + 16 <= len(data) and len(events) < MAX_PACKETS:
        sec, frac, incl, _orig = struct.unpack_from(endian + "IIII", data, pos)
        pos += 16
        if incl > MAX_SNAPSHOT or pos + incl > len(data):
            errors.append(f"packet {index}: invalid captured length")
            break
        frame = data[pos:pos + incl]
        pos += incl
        event = decode_packet(_ts(sec, frac, nanoseconds), frame, linktype, source, index)
        if event:
            events.append(event)
        index += 1
    return events, errors


def _pcapng_events(data: bytes, source: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    if data[:4] != b"\x0a\x0d\x0d\x0a" or len(data) < 28:
        raise ValueError("not a PCAP-NG file")
    events, errors = [], []
    linktypes = []
    offset = 0
    index = 0
    while offset + 12 <= len(data) and len(events) < MAX_PACKETS:
        block_type = struct.unpack_from("<I", data, offset)[0]
        block_len = struct.unpack_from("<I", data, offset + 4)[0]
        if block_len < 12 or offset + block_len > len(data):
            errors.append(f"block {index}: invalid length")
            break
        body = data[offset + 8:offset + block_len - 4]
        if block_type == 0x0a0d0d0a and len(body) >= 4:
            linktypes = []  # new section resets interfaces
        elif block_type == 1 and len(body) >= 4:
            linktypes.append(struct.unpack_from("<H", body, 0)[0])
        elif block_type == 6 and len(body) >= 20:
            ts_high, ts_low, captured = struct.unpack_from(">III", body, 4)
            frame = body[20:20 + min(captured, len(body) - 20)]
            iface = struct.unpack_from("<I", body, 0)[0]
            linktype = linktypes[iface] if iface < len(linktypes) else 1
            event = decode_packet(_ts(ts_high, ts_low, False), frame, linktype, source, index)
            if event:
                events.append(event)
        elif block_type == 3 and len(body) >= 4:
            frame = body[4:]
            linktype = linktypes[0] if linktypes else 1
            event = decode_packet(_ts(0, 0, False), frame, linktype, source, index)
            if event:
                events.append(event)
        offset += block_len
        index += 1
    return events, errors


def parse_pcap(path: Path | str) -> Tuple[List[Dict[str, Any]], List[str], Dict[str, Any]]:
    data = Path(path).read_bytes()
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        events, errors = _pcapng_events(data, str(path))
        kind = "pcapng"
    else:
        events, errors = _pcap_events(data, str(path))
        kind = "pcap"
    summary = {
        "format": kind,
        "packets_decoded": len(events),
        "protocol_counts": dict(Counter(e.get("network_protocol", "unknown") for e in events)),
        "event_type_counts": dict(Counter(e["event_type"] for e in events)),
        "dns_queries": sorted({e["dns_query"] for e in events if e.get("dns_query")})[:100],
        "tls_sni": sorted({e["tls_sni"] for e in events if e.get("tls_sni")})[:100],
        "http_hosts": sorted({e["http_host"] for e in events if e.get("http_host")})[:100],
        "file_transfers": sorted({str(e["file_transfer"]) for e in events if e.get("file_transfer")})[:100],
    }
    return events, errors, summary


def to_json_lines(events: List[Dict[str, Any]]) -> Iterator[str]:
    for event in events:
        yield json.dumps(event, ensure_ascii=False)
