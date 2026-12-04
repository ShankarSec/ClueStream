"""Windows host detections: log clearing, discovery, PowerShell, Sysmon, USB."""
from __future__ import annotations

import re
from typing import Dict, List, Set

from ..mitre import get_mitre_mapping
from ._common import (
    _ev_to_dict,
    _make_alert,
)


def detect_event_log_cleared(events: list) -> List[Dict]:
    """EVENT_LOG_CLEARED — Windows security/system log cleared."""
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        ec = str(d.get("extra", {}).get("event_code", "") or d.get("event_code", ""))
        raw = d.get("raw", "").lower()
        if (d.get("event_type") == "event_log_cleared"
                or ec in ("1102", "517")
                or "log file was cleared" in raw
                or "security audit log cleared" in raw):
            alerts.append(_make_alert(
                alert_type="EVENT_LOG_CLEARED",
                name="Security Event Log Cleared",
                severity="HIGH",
                confidence=90,
                description="Windows security event log was cleared — possible evidence destruction",
                rationale=(
                    "Event log clearing (Event ID 1102/517) is a known defense evasion technique. "
                    "Adversaries clear logs to remove evidence of their activity."
                ),
                recommendation=(
                    "Immediately investigate the account that cleared the log. "
                    "Check SIEM/remote log forwarding for retained events. "
                    "Review prior authentication and privilege events."
                ),
                mitre_attack=get_mitre_mapping("EVENT_LOG_CLEARED"),
                evidence_events=[ev],
                username=d.get("username"),
                hostname=d.get("hostname"),
            evidence_source_complete=True))
    return alerts


def detect_whoami_execution(events: list) -> List[Dict]:
    """WHOAMI_EXECUTION — Discovery tool indicating post-exploitation recon."""
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        raw = d.get("raw", "").lower()
        extra = d.get("extra", {})
        image = str(extra.get("image", "") or extra.get("commandline", "")).lower()
        if ("whoami" in raw or "whoami" in image) and d.get("event_type") in (
            "process_creation", "sysmon", "generic_timestamped", "kv_event"
        ):
            alerts.append(_make_alert(
                alert_type="WHOAMI_EXECUTION",
                name="Whoami — Discovery Recon",
                severity="LOW",
                confidence=60,
                description="whoami execution detected — common post-exploitation discovery step",
                rationale=(
                    "Execution of 'whoami' is frequently observed immediately after initial "
                    "access or privilege escalation to verify current user context."
                ),
                recommendation=(
                    "Correlate with other discovery commands (ipconfig, net user, etc.). "
                    "Determine parent process chain. Investigate if this is interactive or scripted."
                ),
                mitre_attack=get_mitre_mapping("WHOAMI_EXECUTION"),
                evidence_events=[ev],
                hostname=d.get("hostname"),
            evidence_source_complete=True))
    return alerts


# PERF: compiled once, not re-looked-up for every event in the corpus.
_PS_ENCODED = re.compile(r"-[Ee]nco?d?e?[dD]?\s+[A-Za-z0-9+/=]{20,}")
_PS_BYPASS = re.compile(r"-[Ee]xecution[Pp]olicy\s+[Bb]ypass")
_PS_DOWNLOAD = re.compile(
    r"(?:IEX|Invoke-Expression|WebClient|DownloadString|DownloadFile|Start-BitsTransfer)", re.I)
_PS_HIDDEN = re.compile(r"-[Ww]indow[Ss]tyle\s+[Hh]idden")
_PS_NOPROFILE = re.compile(r"-[Nn]o[Pp]rofile")


def detect_powershell_execution(events: list) -> List[Dict]:
    """POWERSHELL_EXECUTION — Encoded or suspicious PowerShell commands."""
    alerts = []
    seen_lines: Set[int] = set()

    for ev in events:
        d = _ev_to_dict(ev)
        raw = d.get("raw", "")
        # PERF: this guard used to run *after* five regexes on every event. Most
        # corpora contain no PowerShell at all, so check the cheap substring
        # first and skip the regex work entirely for non-PowerShell lines.
        raw_lower = raw.lower()
        if "powershell" not in raw_lower and "pwsh" not in raw_lower:
            continue
        extra = d.get("extra", {})
        cmd = str(extra.get("commandline", "") or extra.get("command_line", "") or raw)

        is_encoded = bool(_PS_ENCODED.search(cmd))
        is_bypass = bool(_PS_BYPASS.search(cmd))
        is_download = bool(_PS_DOWNLOAD.search(cmd))
        is_hidden = bool(_PS_HIDDEN.search(cmd))
        is_noprofile = bool(_PS_NOPROFILE.search(cmd))

        if not any([is_encoded, is_bypass, is_download, is_hidden]):
            continue

        line_no = d.get("line_number", 0)
        if line_no in seen_lines:
            continue
        seen_lines.add(line_no)

        flags = [
            f for f, v in [
                ("Encoded", is_encoded), ("BypassPolicy", is_bypass),
                ("Download", is_download), ("Hidden", is_hidden),
                ("NoProfile", is_noprofile),
            ] if v
        ]
        sev = "HIGH" if (is_encoded or is_download) else "MEDIUM"
        conf = 50 + len(flags) * 10

        alerts.append(_make_alert(
            alert_type="POWERSHELL_EXECUTION",
            name="Suspicious PowerShell Execution",
            severity=sev,
            confidence=min(conf, 90),
            description=f"Suspicious PowerShell with flags: {', '.join(flags)}",
            rationale=(
                f"PowerShell invoked with suspicious parameters: {', '.join(flags)}. "
                f"These are common indicators of malicious script execution, "
                f"download-cradle activity, or defense evasion."
            ),
            recommendation=(
                "Decode and analyze the base64 payload if encoded. "
                "Review parent process. Check for staged payload downloads. "
                "Enable PowerShell ScriptBlock logging and AMSI."
            ),
            mitre_attack=get_mitre_mapping("POWERSHELL_EXECUTION"),
            evidence_events=[ev],
            hostname=d.get("hostname"),
            ps_flags=flags,
            command_preview=cmd[:200],
        evidence_source_complete=True))

    return alerts


def detect_sysmon_suspicious_process(events: list) -> List[Dict]:
    """SYSMON_SUSPICIOUS_PROCESS — Living-off-the-land (LOLBins) abuse via Sysmon."""
    LOLBINS = {
        "rundll32.exe": "Rundll32 abuse — common shellcode loader",
        "regsvr32.exe": "Regsvr32 abuse — LOLBin script execution",
        "mshta.exe": "MSHTA abuse — HTA application execution",
        "wscript.exe": "WScript abuse — VBScript/JScript execution",
        "cscript.exe": "CScript abuse — COM script execution",
        "certutil.exe": "CertUtil abuse — file download/decode",
        "bitsadmin.exe": "BITSAdmin abuse — background file transfer",
        "msiexec.exe": "MSIExec abuse — MSI package execution",
        "installutil.exe": "InstallUtil abuse — .NET code execution bypass",
        "regasm.exe": "RegAsm abuse — COM registration code execution",
        "regsvcs.exe": "RegSvcs abuse — .NET COM server code execution",
        "odbcconf.exe": "ODBCConf abuse — DLL loading bypass",
        "ie4uinit.exe": "IE4UInit abuse — command execution",
        "msbuild.exe": "MSBuild abuse — inline task execution",
    }

    alerts = []
    seen_lines: Set[int] = set()

    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") not in ("process_creation", "sysmon"):
            continue
        extra = d.get("extra", {})
        image = str(extra.get("image", "") or extra.get("commandline", "")).lower()
        line_no = d.get("line_number", 0)
        if line_no in seen_lines:
            continue

        for lolbin, description in LOLBINS.items():
            if lolbin in image:
                seen_lines.add(line_no)
                alerts.append(_make_alert(
                    alert_type="SYSMON_SUSPICIOUS_PROCESS",
                    name=f"LOLBin Abuse — {lolbin}",
                    severity="HIGH",
                    confidence=72,
                    description=description,
                    rationale=(
                        f"{lolbin} is a known Living-off-the-Land Binary (LOLBin). "
                        f"Adversaries abuse system tools to evade detection since they are "
                        f"signed by Microsoft and allowed by default policies."
                    ),
                    recommendation=(
                        f"Investigate the parent process and command-line arguments of {lolbin}. "
                        f"Check for network connections spawned from this process. "
                        f"Use AppLocker/WDAC to restrict LOLBin execution."
                    ),
                    mitre_attack={"id": "T1218", "name": "System Binary Proxy Execution",
                                  "tactic": "Defense Evasion",
                                  "url": "https://attack.mitre.org/techniques/T1218/"},
                    evidence_events=[ev],
                    hostname=d.get("hostname"),
                    process_image=lolbin,
                evidence_source_complete=True))
                break

    return alerts


def detect_usb_insertion(events: list) -> List[Dict]:
    """USB_INSERTION — Removable media insertion events."""
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        raw = d.get("raw", "").lower()
        extra = d.get("extra", {})
        is_usb = (
            "usb" in raw and ("insert" in raw or "connect" in raw or "mount" in raw)
            or "removable" in raw
            or str(extra.get("event_id", "")) in ("2003", "2004")  # Windows USB event IDs
        )
        if is_usb:
            alerts.append(_make_alert(
                alert_type="USB_INSERTION",
                name="USB / Removable Media Inserted",
                severity="LOW",
                confidence=55,
                description="Removable USB media insertion detected",
                rationale=(
                    "USB insertion events may indicate unauthorized data transfer attempts, "
                    "introduction of malware, or policy violations."
                ),
                recommendation=(
                    "Verify USB use was authorized. Check DLP policies. "
                    "Review files accessed after insertion. Consider USB device control policies."
                ),
                mitre_attack={"id": "T1052.001", "name": "Exfiltration over Physical Medium: Exfiltration over USB",
                              "tactic": "Exfiltration",
                              "url": "https://attack.mitre.org/techniques/T1052/001/"},
                evidence_events=[ev],
                hostname=d.get("hostname"),
            evidence_source_complete=True))
    return alerts
