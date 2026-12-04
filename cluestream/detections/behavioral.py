"""Behavioural detections that need statistics or multi-host context rather than a single signature.

* BEACONING          - near-constant-interval connections from one source to one destination (C2 heartbeat).
* LATERAL_MOVEMENT   - one account authenticating successfully to several distinct hosts in a short window.
* PASS_THE_HASH      - NTLM network/new-credential logons (type 3 / 9) with the NTLM package and no Kerberos.
"""
from __future__ import annotations

import statistics
from collections import defaultdict
from datetime import timedelta
from typing import Any, Dict, List, Optional

from ..mitre import get_mitre_mapping
from ._common import _ev_to_dict, _isoformat, _make_alert, _sort_with_ts, _ts

_NET_TYPES = {"firewall_connection", "network_connection", "dns_query", "http_request", "apache_request"}
_PRIVATE_USERS = {"", "-", "anonymous logon", "system", "local service", "network service"}


def _ci(d: Dict[str, Any], *names: str) -> Optional[str]:
    """Case-insensitive lookup in the event dict and its extra block (Windows exports vary in key case)."""
    extra = d.get("extra") or {}
    wanted = {n.lower() for n in names}
    for src in (d, extra):
        for k, v in src.items():
            if isinstance(k, str) and k.lower() in wanted and v not in (None, ""):
                return str(v)
    return None


def detect_beaconing(events: list, min_events: int = 8, max_jitter: float = 0.2,
                     min_interval_secs: float = 5.0) -> List[Dict]:
    """BEACONING - >= ``min_events`` connections from a source to one destination with a coefficient of variation
    (stdev / mean of the inter-arrival times) <= ``max_jitter``. Intervals under ``min_interval_secs`` are ignored so that
    ordinary bursts (page loads, retries) are not mistaken for a heartbeat."""
    groups: Dict[tuple, list] = defaultdict(list)
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") not in _NET_TYPES or not d.get("source_ip") or not _ts(ev):
            continue
        extra = d.get("extra") or {}
        dest = d.get("dest_ip") or extra.get("domain") or extra.get("host") or ""
        if not dest:
            continue
        groups[(d["source_ip"], str(dest).lower(), d.get("port"))].append(ev)

    alerts: List[Dict] = []
    for (src, dest, port), evs in groups.items():
        if len(evs) < min_events:
            continue
        evs, times = _sort_with_ts(evs)
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        gaps = [g for g in gaps if g > 0]
        if len(gaps) < min_events - 1:
            continue
        mean = statistics.fmean(gaps)
        if mean < min_interval_secs:
            continue
        cv = statistics.pstdev(gaps) / mean
        if cv > max_jitter:
            continue
        conf = max(55.0, min(95.0, 95.0 - cv * 100 + min(len(evs), 40) / 4))
        alerts.append(_make_alert(
            alert_type="BEACONING",
            name="Periodic Beaconing to Single Destination",
            severity="HIGH" if len(evs) >= 20 else "MEDIUM",
            confidence=conf,
            description=(f"{src} contacted {dest}{':' + str(port) if port else ''} {len(evs)} times at ~{mean:.0f}s "
                         f"intervals (jitter {cv:.0%})"),
            rationale=("Human-driven traffic is irregular; automated implants check in on a near-fixed timer. "
                       f"Inter-arrival coefficient of variation {cv:.3f} over {len(gaps)} gaps."),
            recommendation="Identify the process on the source host, inspect the destination reputation, and block it if unknown.",
            mitre_attack=get_mitre_mapping("BEACONING"),
            evidence_events=evs[:10],
            source_ip=src, dest_ip=dest if dest.replace(".", "").isdigit() else None,
            beacon_interval_secs=round(mean, 1), beacon_jitter=round(cv, 3), connection_count=len(evs),
        evidence_source_complete=True, evidence_identity_events=evs))
    return alerts


def detect_lateral_movement(events: list, min_hosts: int = 3, window_minutes: int = 15) -> List[Dict]:
    """LATERAL_MOVEMENT - one named account logs on successfully to >= ``min_hosts`` distinct machines inside the window."""
    by_user: Dict[str, list] = defaultdict(list)
    for ev in events:
        d = _ev_to_dict(ev)
        user = (d.get("username") or "").strip()
        if (d.get("event_type") != "authentication_success" or not user or user.lower() in _PRIVATE_USERS
                or user.endswith("$") or not _ts(ev)):
            continue
        by_user[user.lower()].append(ev)

    window = timedelta(minutes=window_minutes)
    alerts: List[Dict] = []
    for user, evs in by_user.items():
        evs, times = _sort_with_ts(evs)
        targets = [(_ev_to_dict(e).get("hostname") or _ev_to_dict(e).get("dest_ip") or "") for e in evs]
        i = 0
        while i < len(evs):
            j = i
            while j < len(evs) and times[j] - times[i] <= window:
                j += 1
            hosts = {t for t in targets[i:j] if t}
            if len(hosts) >= min_hosts:
                alerts.append(_make_alert(
                    alert_type="LATERAL_MOVEMENT",
                    name="Account Authenticated To Multiple Hosts",
                    severity="HIGH",
                    confidence=min(90.0, 60.0 + 8 * len(hosts)),
                    description=f"'{user}' logged on to {len(hosts)} distinct hosts within {window_minutes} minutes: "
                                f"{', '.join(sorted(hosts)[:6])}",
                    rationale="Fan-out of one account across machines in minutes is how operators pivot (T1021).",
                    recommendation="Confirm the account owner, review logon types, and reset the credential if unexpected.",
                    mitre_attack=get_mitre_mapping("LATERAL_MOVEMENT"),
                    evidence_events=evs[i:j][:10],
                    username=user, hostname=sorted(hosts)[0], affected_hosts=sorted(hosts),
                    source_ip=_ev_to_dict(evs[i]).get("source_ip"),
                evidence_source_complete=True, evidence_identity_events=evs[i:j]))
                i = j
            else:
                i += 1
    return alerts


def detect_pass_the_hash(events: list) -> List[Dict]:
    """PASS_THE_HASH - 4624 logon type 9 (NewCredentials) or type 3 using NTLM with a non-machine account and a remote source."""
    alerts: List[Dict] = []
    seen = set()
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") != "authentication_success":
            continue
        ltype = _ci(d, "LogonType", "logon_type")
        pkg = (_ci(d, "AuthenticationPackageName", "authentication_package") or "").upper()
        user = (d.get("username") or _ci(d, "TargetUserName") or "").strip()
        if ltype not in ("3", "9") or "NTLM" not in pkg or not user or user.endswith("$"):
            continue
        if user.lower() in _PRIVATE_USERS or not d.get("source_ip") or d["source_ip"] in ("127.0.0.1", "::1", "-"):
            continue
        if ltype == "3" and (_ci(d, "LmPackageName", "lm_package") or "").upper() not in ("NTLM V1", "NTLM V2", ""):
            continue
        key = (user.lower(), d["source_ip"], ltype)
        if key in seen:
            continue
        seen.add(key)
        alerts.append(_make_alert(
            alert_type="PASS_THE_HASH",
            name="Possible Pass-the-Hash Logon",
            severity="HIGH",
            confidence=60 if ltype == "3" else 70,
            description=f"NTLM logon type {ltype} for '{user}' from {d['source_ip']} (no Kerberos)",
            rationale="Type 9 NTLM logons and remote type 3 NTLM logons for user accounts are typical of reused password hashes.",
            recommendation="Check whether the source host should reach this target; enforce Kerberos / restrict NTLM; rotate the credential.",
            mitre_attack=get_mitre_mapping("PASS_THE_HASH"),
            evidence_events=[ev], username=user, source_ip=d["source_ip"], hostname=d.get("hostname"),
            logon_type=ltype, first_seen=_isoformat(_ts(ev)),
        evidence_source_complete=True))
    return alerts
