"""Advanced Windows detections - Phase 2 enhancements.

Additional Windows-focused detections for LSASS dumping, RDP attacks,
PowerShell obfuscation, scheduled task abuse, and more.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Dict, List

from ..mitre import get_mitre_mapping
from ._common import _ev_to_dict, _make_alert, _sort_with_ts


def detect_lsass_dumping(events: list) -> List[Dict]:
    """
    LSASS_DUMP — LSASS process memory access (credential dumping attempt).
    """
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("process_access", "process_created", "sysmon_event_10"):
            raw = d.get("raw", "").lower()
            image = d.get("extra", {}).get("image", "") or d.get("image", "")
            if "lsass.exe" in raw.lower() or "lsass.exe" in image.lower():
                alerts.append(_make_alert(
                    alert_type="LSASS_DUMP",
                    name="LSASS Memory Access Detected",
                    severity="CRITICAL",
                    confidence=85,
                    description=f"Process accessed LSASS memory from {d.get('image', 'unknown')}",
                    rationale="Access to LSASS process memory is a strong indicator of credential dumping (Mimikatz, etc.).",
                    recommendation="Investigate the accessing process immediately. Isolate the host if malicious. Dump and analyze the accessing process memory.",
                    mitre_attack=get_mitre_mapping("T1003"),
                    evidence_events=[ev],
                    source_ip=d.get("source_ip"),
                    image=d.get("image", ""),
                    evidence_source_complete=True,
                ))
    return alerts


def detect_rdp_bruteforce(events: list, threshold: int = 5, window_minutes: int = 10) -> List[Dict]:
    """
    RDP_BRUTE_FORCE — RDP authentication failures from same IP.
    """
    from ._common import _Windows

    by_ip: Dict[str, list] = defaultdict(list)
    alerts = []
    window = timedelta(minutes=window_minutes)

    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("rdp_failure", "rdp_auth_failure", "rdp_connection_failed") and d.get("source_ip"):
            by_ip[d["source_ip"]].append(ev)

    for ip, evs in by_ip.items():
        evs, evs_ts = _sort_with_ts(evs)
        _w = _Windows(evs_ts, window)
        for i, j, t0, _cnt in _w:
            if _cnt < threshold:
                continue
            window_evs = evs[i:j]
            if len(window_evs) >= threshold:
                key = f"rdp:{ip}:{t0.isoformat()}"
                _w.skip_to(j)
                alerts.append(_make_alert(
                    alert_type="RDP_BRUTE_FORCE",
                    name="RDP Brute-Force Authentication",
                    severity="HIGH",
                    confidence=75,
                    description=f"{len(window_evs)} RDP authentication failures from {ip} within {window_minutes} minutes",
                    rationale=f"Repeated RDP authentication failures from {ip} suggest credential brute-forcing against Remote Desktop services.",
                    recommendation="Block source IP at firewall. Enable Network Level Authentication (NLA) on RDP. Enforce MFA for remote access.",
                    mitre_attack=get_mitre_mapping("T1110.001"),
                    evidence_events=window_evs,
                    source_ip=ip,
                    failed_attempts=len(window_evs),
                    evidence_source_complete=True,
                ))
                continue

    return alerts


def detect_powershell_encoded_command(events: list) -> List[Dict]:
    """
    POWERSHELL_ENCODED_COMMAND — PowerShell with encoded command (-EncodedCommand).
    """
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("process_created", "powershell_execution", "sysmon_event_1"):
            raw = d.get("raw", "").lower()
            command_line = d.get("extra", {}).get("command_line", "") or d.get("command_line", "")
            if "-encodedcommand" in raw.lower() or "-enc" in raw.lower():
                if "powershell" in raw.lower() or "pwsh" in raw.lower():
                    alerts.append(_make_alert(
                        alert_type="POWERSHELL_ENCODED_COMMAND",
                        name="PowerShell Encoded Command Execution",
                        severity="HIGH",
                        confidence=80,
                        description="PowerShell executed with encoded command (-EncodedCommand)",
                        rationale="Encoded PowerShell commands are commonly used to obfuscate malicious payloads and evade detection.",
                        recommendation="Investigate the decoded command. Review PowerShell operational logs (Event ID 4104) for script block logging.",
                        mitre_attack=get_mitre_mapping("T1059.001"),
                        evidence_events=[ev],
                        source_ip=d.get("source_ip"),
                        username=d.get("username"),
                        command_line=d.get("command_line", ""),
                        evidence_source_complete=True,
                    ))
    return alerts


def detect_scheduled_task_creation(events: list) -> List[Dict]:
    """
    SCHEDULED_TASK_CREATED — Scheduled task created (persistence mechanism).
    """
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("scheduled_task_created", "task_scheduler_event", "sysmon_event_1"):
            image = d.get("extra", {}).get("image", "") or d.get("image", "")
            raw_lower = d.get("raw", "").lower()
            if "schtasks.exe" in raw_lower or "schtasks" in raw_lower or image.lower().endswith("schtasks.exe"):
                alerts.append(_make_alert(
                    alert_type="SCHEDULED_TASK_CREATED",
                    name="Scheduled Task Created",
                    severity="MEDIUM",
                    confidence=70,
                    description=f"Scheduled task created via {d.get('image', 'schtasks.exe')}",
                    rationale="Scheduled tasks are a common persistence mechanism. Adversaries use them to maintain access or execute code at specific times.",
                    recommendation="Review the created task for suspicious commands or schedules. Verify the task was authorized.",
                    mitre_attack=get_mitre_mapping("T1053"),
                    evidence_events=[ev],
                    source_ip=d.get("source_ip"),
                    username=d.get("username"),
                    evidence_source_complete=True,
                ))
    return alerts


def detect_wmi_event_subscription(events: list) -> List[Dict]:
    """
    WMI_EVENT_SUBSCRIPTION — WMI event subscription created (persistence).
    """
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("wmi_event_subscription", "wmi_consumer_created") or "wmi" in d.get("raw", "").lower():
            if "consumer" in d.get("raw", "").lower() or "eventconsumer" in d.get("raw", "").lower():
                alerts.append(_make_alert(
                    alert_type="WMI_EVENT_SUBSCRIPTION",
                    name="WMI Event Subscription Created",
                    severity="HIGH",
                    confidence=75,
                    description="WMI event consumer created - potential persistence mechanism",
                    rationale="WMI event subscriptions can be used to execute code in response to system events, providing persistence.",
                    recommendation="Review WMI event consumers for suspicious subscriptions. Remove unauthorized consumers.",
                    mitre_attack=get_mitre_mapping("T1047"),
                    evidence_events=[ev],
                    source_ip=d.get("source_ip"),
                    evidence_source_complete=True,
                ))
    return alerts


def detect_kerberoasting_attempt(events: list) -> List[Dict]:
    """
    KERBEROASTING — Kerberos ticket service request patterns.
    """
    from ._common import _Windows

    by_ip: Dict[str, list] = defaultdict(list)
    alerts = []
    window = timedelta(minutes=10)

    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("kerberos_tgs_request", "kerberos_tgs_re", "krb5_tgs") and d.get("source_ip"):
            by_ip[d["source_ip"]].append(ev)

    for ip, evs in by_ip.items():
        if len(evs) >= 5:
            evs, evs_ts = _sort_with_ts(evs)
            _w = _Windows(evs_ts, window)
            for i, j, t0, _cnt in _w:
                if _cnt < 5:
                    continue
                window_evs = evs[i:j]
                if len(window_evs) >= 5:
                    alerts.append(_make_alert(
                        alert_type="KERBEROASTING",
                        name="Kerberoasting Activity Detected",
                        severity="HIGH",
                        confidence=75,
                        description=f"{len(window_evs)} Kerberos TGS requests from {ip} within 10 minutes",
                        rationale=f"High volume of Kerberos TGS requests from {ip} suggests Kerberoasting attack to extract service account credentials.",
                        recommendation="Investigate the source IP and service accounts targeted. Rotate service account passwords. Monitor for ticket export.",
                        mitre_attack=get_mitre_mapping("T1558.003"),
                        evidence_events=window_evs,
                        source_ip=ip,
                        ticket_count=len(window_evs),
                        evidence_source_complete=True,
                    ))
                    _w.skip_to(j)
                    break

    return alerts


def detect_pass_the_hash_attempt(events: list) -> List[Dict]:
    """
    PASS_THE_HASH — NTLM hash authentication attempts.
    """
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("ntlm_auth", "pass_the_hash", "ntlm_authentication"):
            raw = d.get("raw", "").lower()
            if "ntlm" in raw.lower() or "pass_the_hash" in raw.lower():
                alerts.append(_make_alert(
                    alert_type="PASS_THE_HASH",
                    name="Pass-the-Hash Authentication Attempt",
                    severity="HIGH",
                    confidence=80,
                    description=f"NTLM authentication detected from {d.get('source_ip', 'unknown')}",
                    rationale="Pass-the-hash attacks use captured NTLM hashes to authenticate without knowing the plaintext password.",
                    recommendation="Investigate the source IP and target accounts. Consider migrating away from NTLM to Kerberos. Enable LSA Protection.",
                    mitre_attack=get_mitre_mapping("T1550.002"),
                    evidence_events=[ev],
                    source_ip=d.get("source_ip"),
                    username=d.get("username"),
                    evidence_source_complete=True,
                ))
    return alerts


def detect_wmi_remote_execution(events: list) -> List[Dict]:
    """
    WMI_REMOTE_EXECUTION — WMI remote process creation (lateral movement).
    """
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("wmi_process_create", "wmi_remote_execution") or "wmi" in d.get("raw", "").lower():
            if "create" in d.get("raw", "").lower() or "execute" in d.get("raw", "").lower():
                alerts.append(_make_alert(
                    alert_type="WMI_REMOTE_EXECUTION",
                    name="WMI Remote Process Execution",
                    severity="HIGH",
                    confidence=75,
                    description=f"WMI remote process execution from {d.get('source_ip', 'unknown')}",
                    rationale="WMI remote execution is a common lateral movement technique used by adversaries to execute code on remote systems.",
                    recommendation="Investigate the source and target of the WMI execution. Review WMI event logs for suspicious consumers.",
                    mitre_attack=get_mitre_mapping("T1047"),
                    evidence_events=[ev],
                    source_ip=d.get("source_ip"),
                    evidence_source_complete=True,
                ))
    return alerts


__all__ = [
    "detect_lsass_dumping",
    "detect_rdp_bruteforce",
    "detect_powershell_encoded_command",
    "detect_scheduled_task_creation",
    "detect_wmi_event_subscription",
    "detect_kerberoasting_attempt",
    "detect_pass_the_hash_attempt",
    "detect_wmi_remote_execution",
]
