"""Cloud and network detections - Phase 2 enhancements.

Additional detections for network reconnaissance, port scanning, and
web application attacks that are not covered by cloud_advanced.py.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Dict, List

from ..mitre import get_mitre_mapping
from ._common import _ev_to_dict, _make_alert, _sort_with_ts


def detect_network_port_scan_stealth(events: list, threshold: int = 10, window_minutes: int = 5) -> List[Dict]:
    """PORT_SCAN_STEALTH — Slow port scan detected."""
    from ._common import _Windows

    by_ip: Dict[str, list] = defaultdict(list)
    alerts = []
    window = timedelta(minutes=window_minutes)

    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("firewall_deny", "connection_refused", "port_scan") and d.get("source_ip"):
            by_ip[d["source_ip"]].append(ev)

    for ip, evs in by_ip.items():
        evs, evs_ts = _sort_with_ts(evs)
        _w = _Windows(evs_ts, window)
        for i, j, t0, _cnt in _w:
            if _cnt < threshold:
                continue
            window_evs = evs[i:j]
            if len(window_evs) >= threshold:
                alerts.append(_make_alert(
                    alert_type="PORT_SCAN_STEALTH",
                    name="Stealth Port Scan Detected",
                    severity="MEDIUM",
                    confidence=65,
                    description=f"{len(window_evs)} connection attempts from {ip} across multiple ports within {window_minutes} minutes",
                    rationale=f"High volume of connection attempts from {ip} to multiple ports suggests port scanning activity.",
                    recommendation="Block source IP at firewall. Review firewall logs for successful connections. Implement IDS/IPS rules for port scan detection.",
                    mitre_attack=get_mitre_mapping("T1046"),
                    evidence_events=window_evs[:20],
                    source_ip=ip,
                    connection_count=len(window_evs),
                    evidence_source_complete=True,
                ))
                continue

    return alerts


def detect_data_exfiltration_over_https(events: list, threshold: int = 100, window_minutes: int = 60) -> List[Dict]:
    """DATA_EXFILTRATION_HTTPS — Large volume HTTPS data transfer."""
    from ._common import _Windows

    by_ip: Dict[str, list] = defaultdict(list)
    alerts = []
    window = timedelta(minutes=window_minutes)

    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("http_post", "https_post", "cloud_upload", "data_upload") and d.get("source_ip"):
            by_ip[d["source_ip"]].append(ev)

    for ip, evs in by_ip.items():
        evs, evs_ts = _sort_with_ts(evs)
        _w = _Windows(evs_ts, window)
        for i, j, t0, _cnt in _w:
            if _cnt < threshold:
                continue
            window_evs = evs[i:j]
            if len(window_evs) >= threshold:
                alerts.append(_make_alert(
                    alert_type="DATA_EXFILTRATION_HTTPS",
                    name="Data Exfiltration Over HTTPS",
                    severity="HIGH",
                    confidence=70,
                    description=f"{len(window_evs)} HTTPS POST/upload requests from {ip} within {window_minutes} minutes",
                    rationale=f"High volume of HTTPS POST/upload traffic from {ip} suggests potential data exfiltration over encrypted channel.",
                    recommendation="Review uploaded content. Block source IP if unauthorized. Implement DLP controls for outbound traffic.",
                    mitre_attack=get_mitre_mapping("T1041"),
                    evidence_events=window_evs[:20],
                    source_ip=ip,
                    request_count=len(window_evs),
                    evidence_source_complete=True,
                ))
                continue

    return alerts


def detect_kerberos_golden_ticket(events: list) -> List[Dict]:
    """GOLDEN_TICKET — Kerberos Golden Ticket detection."""
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("kerberos_tgs_request", "kerberos_tgs_re", "kerberos_tgs") and d.get("source_ip"):
            raw = d.get("raw", "").lower()
            if "golden" in raw.lower() or "krbtgt" in raw.lower() or "forged" in raw.lower():
                alerts.append(_make_alert(
                    alert_type="GOLDEN_TICKET",
                    name="Kerberoasting Ticket (Golden Ticket) Detected",
                    severity="CRITICAL",
                    confidence=85,
                    description=f"Golden Ticket Kerberos authentication from {d.get('source_ip', 'unknown')}",
                    rationale=f"Golden Ticket Kerberos authentication from {d.get('source_ip', 'unknown')} detected. This indicates possible domain compromise.",
                    recommendation="Immediately reset krbtgt account password twice. Review Kerberos authentication events for forged tickets.",
                    mitre_attack=get_mitre_mapping("T1558.003"),
                    evidence_events=[ev],
                    source_ip=d.get("source_ip"),
                    username=d.get("username"),
                    evidence_source_complete=True,
                ))
    return alerts


def detect_wmi_remote_execution(events: list) -> List[Dict]:
    """WMI_REMOTE_EXECUTION — WMI remote process execution (lateral movement)."""
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("wmi_process_creation", "wmi_remote_execution") or "wmi" in d.get("raw", "").lower():
            if "create" in d.get("raw", "").lower() or "execute" in d.get("raw", "").lower() or "wmi" in d.get("raw", "").lower():
                alerts.append(_make_alert(
                    alert_type="WMI_REMOTE_EXECUTION",
                    name="WMI Remote Process Execution",
                    severity="HIGH",
                    confidence=75,
                    description=f"WMI remote process execution from {d.get('source_ip', 'unknown')}",
                    rationale=f"WMI remote execution from {d.get('source_ip', 'unknown')} detected. WMI remote execution is a common lateral movement technique.",
                    recommendation="Review WMI event logs for suspicious remote execution. Confirm with system administrators.",
                    mitre_attack=get_mitre_mapping("T1047"),
                    evidence_events=[ev],
                    source_ip=d.get("source_ip"),
                    evidence_source_complete=True,
                ))
    return alerts


__all__ = [
    "detect_network_port_scan_stealth",
    "detect_data_exfiltration_over_https",
    "detect_kerberos_golden_ticket",
    "detect_wmi_remote_execution",
]
