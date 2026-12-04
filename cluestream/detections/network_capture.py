"""Detectors for events produced by the native PCAP/PCAP-NG reader."""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, List, Set

from ..mitre import get_mitre_mapping
from ._common import _ev_to_dict, _make_alert, _sort_with_ts


def _is_capture(ev) -> bool:
    """Only events produced by the native capture reader are in scope."""
    d = _ev_to_dict(ev)
    return ((d.get("extra") or {}).get("_cs_source") == "pcap"
            or d.get("_cs_source") == "pcap")


def detect_capture_port_scan(events: list, threshold: int = 5) -> List[Dict]:
    """PORT_SCAN from packet-derived flow events."""
    by_ip: Dict[str, list] = defaultdict(list)
    for ev in events:
        if not _is_capture(ev):
            continue
        d = _ev_to_dict(ev)
        if d.get("source_ip") and d.get("dest_port") and d.get("event_type") in (
                "tcp_flow", "udp_flow", "dns_query", "http_request", "tls_client_hello",
                "smb_session", "ldap_query", "rdp_session", "kerberos_auth", "ntlm_auth"):
            by_ip[d["source_ip"]].append(ev)
    alerts, seen = [], set()
    for ip, evs in by_ip.items():
        ports = {_ev_to_dict(e).get("dest_port") for e in evs}
        if len(ports) < threshold:
            continue
        key = f"capture_scan:{ip}"
        if key in seen:
            continue
        seen.add(key)
        evs, _ = _sort_with_ts(evs)
        alerts.append(_make_alert(
            alert_type="PORT_SCAN", name="Packet Capture Port Scan",
            severity="MEDIUM", confidence=78,
            description=f"Source {ip} contacted {len(ports)} distinct ports in a packet capture.",
            rationale="Multiple destination ports from one source in network telemetry are consistent with reconnaissance.",
            recommendation="Correlate the source with endpoint process telemetry and firewall policy.",
            mitre_attack=get_mitre_mapping("PORT_SCAN"), evidence_events=evs[:12],
            source_ip=ip, port_count=len(ports), ports_scanned=sorted(p for p in ports if p)))
    return alerts


def detect_capture_external_http(events: list) -> List[Dict]:
    """Informational HTTP metadata finding from captured traffic."""
    alerts: List[Dict] = []
    for ev in events:
        if not _is_capture(ev):
            continue
        d = _ev_to_dict(ev)
        if d.get("event_type") != "http_request":
            continue
        extra = d.get("extra") or {}
        host = str(extra.get("http_host") or "")
        if not host or host.endswith(".internal"):
            continue
        alerts.append(_make_alert(
            alert_type="WEB_RECON", name="Outbound HTTP Metadata Observed",
            severity="LOW", confidence=55,
            description=f"HTTP request to {host} observed in packet capture from {d.get('source_ip') or 'unknown source'}.",
            rationale="HTTP metadata is available for review; it is not by itself evidence of malicious activity.",
            recommendation="Validate the destination against policy and correlate with endpoint process creation.",
            mitre_attack=get_mitre_mapping("WEB_RECON"), evidence_events=[ev],
            source_ip=d.get("source_ip"), hostname=host))
    return alerts


def detect_capture_sensitive_protocol(events: list) -> List[Dict]:
    """Sensitive internal protocols observed in captured traffic."""
    groups: Dict[tuple, list] = defaultdict(list)
    labels = {
        "smb_session": "SMB", "ldap_query": "LDAP", "rdp_session": "RDP",
        "kerberos_auth": "Kerberos", "ntlm_auth": "NTLM",
    }
    for ev in events:
        if not _is_capture(ev):
            continue
        d = _ev_to_dict(ev)
        if d.get("event_type") in labels:
            groups[(d.get("source_ip"), d["event_type"])].append(ev)
    alerts = []
    for (ip, etype), evs in groups.items():
        alerts.append(_make_alert(
            alert_type="LATERAL_MOVEMENT", name=f"{labels[etype]} Activity in Capture",
            severity="MEDIUM", confidence=68,
            description=f"{labels[etype]} traffic observed from {ip or 'unknown source'}.",
            rationale="Administrative protocols in network telemetry should be correlated with authentication and endpoint evidence.",
            recommendation="Review the corresponding host logs and confirm the activity is authorised.",
            mitre_attack=get_mitre_mapping("LATERAL_MOVEMENT"), evidence_events=evs[:10],
            source_ip=ip, protocol=labels[etype]))
    return alerts


def detect_capture_file_transfer(events: list) -> List[Dict]:
    """File-transfer indicators from captured traffic."""
    groups: Dict[str, list] = defaultdict(list)
    for ev in events:
        if not _is_capture(ev):
            continue
        d = _ev_to_dict(ev)
        if (d.get("extra") or {}).get("file_transfer"):
            groups[str(d.get("source_ip") or "unknown")].append(ev)
    alerts = []
    for ip, evs in groups.items():
        kinds = sorted({str((_ev_to_dict(e).get("extra") or {}).get("file_transfer")) for e in evs})
        alerts.append(_make_alert(
            alert_type="LARGE_DATA_EXFIL", name="File Transfer Observed in Capture",
            severity="MEDIUM", confidence=62,
            description=f"File-transfer indicators ({', '.join(kinds)}) observed from {ip}.",
            rationale="Transfer metadata should be corroborated with source and destination endpoint evidence before conclusion.",
            recommendation="Identify the transferred files and validate the business context.",
            mitre_attack=get_mitre_mapping("LARGE_DATA_EXFIL"), evidence_events=evs[:10],
            source_ip=ip, transfer_types=kinds))
    return alerts


def detect_capture_dns_metadata(events: list) -> List[Dict]:
    """Low-confidence DNS metadata finding for captured queries."""
    seen: Set[tuple] = set()
    alerts: List[Dict] = []
    for ev in events:
        if not _is_capture(ev):
            continue
        d = _ev_to_dict(ev)
        if d.get("event_type") != "dns_query":
            continue
        extra = d.get("extra") or {}
        domain = str(extra.get("dns_query") or "")
        if not domain:
            continue
        key = (d.get("source_ip"), domain)
        if key in seen:
            continue
        seen.add(key)
        alerts.append(_make_alert(
            alert_type="DNS_QUERY", name="DNS Query Observed in Capture",
            severity="LOW", confidence=50,
            description=f"DNS query for {domain} from {d.get('source_ip') or 'unknown source'} in packet capture.",
            rationale="DNS metadata is a lead, not proof of malicious intent; corroborate with endpoint and threat intelligence.",
            recommendation="Validate the domain against policy and retain the query for timeline reconstruction.",
            mitre_attack=get_mitre_mapping("DNS_TUNNELING"), evidence_events=[ev],
            source_ip=d.get("source_ip"), domain=domain))
        if len(alerts) >= 50:
            break
    return alerts
