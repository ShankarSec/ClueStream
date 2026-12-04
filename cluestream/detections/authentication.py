"""Authentication detections: brute force, spraying, account lifecycle, VPN, travel."""
from __future__ import annotations

import bisect
from collections import defaultdict
from ipaddress import ip_address
from datetime import timedelta
from typing import Dict, List, Set

from ..mitre import get_mitre_mapping
from ..severity import calculate_severity
from ._common import (
    _Windows,
    _ev_to_dict,
    _isoformat,
    _make_alert,
    _sort_with_ts,
    _ts,
)


def detect_ssh_bruteforce(events: list, threshold: int = 4, window_minutes: int = 5) -> List[Dict]:
    """
    AUTH_BRUTE_FORCE — Multiple auth failures from same IP within time window.
    """
    failures_by_ip: Dict[str, list] = defaultdict(list)
    alerts: List[Dict] = []

    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") == "authentication_failure" and d.get("source_ip") and _ts(ev):
            failures_by_ip[d["source_ip"]].append(ev)

    window = timedelta(minutes=window_minutes)

    for ip, attempts in failures_by_ip.items():
        attempts, attempts_ts = _sort_with_ts(attempts)
        seen_windows: Set[str] = set()

        _w = _Windows(attempts_ts, window)
        for i, j, t0, _cnt in _w:
            if _cnt < threshold:
                continue
            window_evs = attempts[i:j]
            if len(window_evs) >= threshold:
                wkey = f"{ip}:{t0.isoformat()}"
                if wkey in seen_windows:
                    continue
                seen_windows.add(wkey)

                sev = calculate_severity("AUTH_BRUTE_FORCE", {"failed_attempts": len(window_evs)})
                conf = min(50 + len(window_evs) * 5, 95)
                alerts.append(_make_alert(
                    alert_type="AUTH_BRUTE_FORCE",
                    name="Authentication Brute-Force",
                    severity=sev,
                    confidence=conf,
                    description=(
                        f"{len(window_evs)} authentication failures from {ip} "
                        f"within {window_minutes} minutes"
                    ),
                    rationale=(
                        f"Source IP {ip} generated {len(window_evs)} consecutive failed "
                        f"authentication attempts within a {window_minutes}-minute window. "
                        f"This pattern is consistent with automated credential brute-forcing."
                    ),
                    recommendation=(
                        "Block source IP at firewall/perimeter. Enable account lockout policy. "
                        "Review authentication logs for the targeted accounts. "
                        "Consider deploying MFA."
                    ),
                    mitre_attack=get_mitre_mapping("AUTH_BRUTE_FORCE"),
                    evidence_events=window_evs,
                    source_ip=ip,
                    failed_attempts=len(window_evs),
                    window_minutes=window_minutes,
                evidence_source_complete=True))
                # CLUESTREAM fix (AUD-DET-09): continue to the next non-overlapping
                # burst from this entity instead of silently dropping later attacks.
                _w.skip_to(j)
                continue

    return alerts


def detect_failure_then_success(
    events: list, threshold: int = 3, window_minutes: int = 10
) -> List[Dict]:
    """
    AUTH_FAILURES_THEN_SUCCESS — Failures immediately before a success (possible password spray success).
    """
    by_ip: Dict[str, list] = defaultdict(list)
    alerts: List[Dict] = []
    seen: Set[str] = set()

    # AUD-MEM-01: only authentication events can contribute to this finding.
    # The previous filter accepted *every* timestamped event with a source IP.
    # On a large web-access ZIP (no auth events at all) that materialised every
    # spooled event back into RAM, defeating the disk spool and exhausting the
    # worker's address-space limit (observed as "analysis failed: memory").
    # Keeping just failures + successes is semantically identical and bounded.
    for ev in events:
        d = _ev_to_dict(ev)
        if (d.get("event_type") in ("authentication_failure", "authentication_success")
                and d.get("source_ip") and _ts(ev)):
            by_ip[d["source_ip"]].append(ev)

    window = timedelta(minutes=window_minutes)

    for ip, ip_evs in by_ip.items():
        ip_evs, ip_evs_ts = _sort_with_ts(ip_evs)
        fail_idx = [k for k, e in enumerate(ip_evs)
                    if _ev_to_dict(e).get("event_type") == "authentication_failure"]
        fail_ts = [ip_evs_ts[k] for k in fail_idx]

        for i, ev in enumerate(ip_evs):
            d = _ev_to_dict(ev)
            if d.get("event_type") != "authentication_success":
                continue

            success_time = ip_evs_ts[i]
            lo = bisect.bisect_left(fail_ts, success_time - window)
            hi = min(bisect.bisect_left(fail_ts, success_time), bisect.bisect_left(fail_idx, i))
            prev_failures = [ip_evs[k] for k in fail_idx[lo:hi]]

            if len(prev_failures) >= threshold:
                key = f"{ip}:{_isoformat(success_time)}"
                if key in seen:
                    continue
                seen.add(key)

                username = d.get("username") or d.get("successful_username")
                sev = calculate_severity("AUTH_FAILURES_THEN_SUCCESS", {
                    "failed_attempts": len(prev_failures), "subsequent_success": True
                })
                alerts.append(_make_alert(
                    alert_type="AUTH_FAILURES_THEN_SUCCESS",
                    name="Authentication Failures Followed by Success",
                    severity=sev,
                    confidence=85,
                    description=(
                        f"Successful authentication from {ip} as '{username}' "
                        f"preceded by {len(prev_failures)} failures within {window_minutes} minutes"
                    ),
                    rationale=(
                        f"Successful logon from {ip} occurred after {len(prev_failures)} failed "
                        f"attempts within {window_minutes} minutes. This pattern strongly suggests "
                        f"a successful brute-force or credential-stuffing attack."
                    ),
                    recommendation=(
                        f"Immediately investigate the authenticated session for {username}. "
                        "Review all actions taken post-authentication. Reset credentials. "
                        "Block source IP. Enable MFA."
                    ),
                    mitre_attack=get_mitre_mapping("AUTH_FAILURES_THEN_SUCCESS"),
                    evidence_events=prev_failures + [ev],
                    source_ip=ip,
                    username=username,
                    failed_attempts=len(prev_failures),
                    successful_username=username,
                    success_time=_isoformat(success_time),
                evidence_source_complete=True))
                # CLUESTREAM fix (AUD-DET-09): a later success after another burst is
                # a separate finding; do not stop after the first one.
                continue

    return alerts


def detect_multi_account_failures(
    events: list, threshold: int = 3, window_minutes: int = 5
) -> List[Dict]:
    """
    MULTI_ACCOUNT_FAILURES — Single IP targeting multiple usernames (password spray).
    """
    by_ip: Dict[str, list] = defaultdict(list)
    alerts: List[Dict] = []
    seen: Set[str] = set()
    window = timedelta(minutes=window_minutes)

    for ev in events:
        d = _ev_to_dict(ev)
        if (d.get("event_type") == "authentication_failure"
                and d.get("source_ip") and d.get("username") and _ts(ev)):
            by_ip[d["source_ip"]].append(ev)

    for ip, evs in by_ip.items():
        evs, evs_ts = _sort_with_ts(evs)
        _w = _Windows(evs_ts, window, keys=[_ev_to_dict(e).get("username", "") for e in evs])
        for i, j, t0, _cnt in _w:
            if _cnt < threshold:
                continue
            window_evs = evs[i:j]
            usernames = set(_ev_to_dict(e).get("username", "") for e in window_evs)
            if len(usernames) >= threshold:
                key = f"{ip}:{t0.isoformat()}"
                if key in seen:
                    continue
                seen.add(key)
                alerts.append(_make_alert(
                    alert_type="MULTI_ACCOUNT_FAILURES",
                    name="Password Spray — Multiple Account Failures",
                    severity="HIGH",
                    confidence=80,
                    description=(
                        f"IP {ip} attempted {len(usernames)} unique accounts "
                        f"within {window_minutes} minutes"
                    ),
                    rationale=(
                        f"Source {ip} targeted {len(usernames)} unique usernames with authentication "
                        f"failures in {window_minutes} minutes — classic password spray pattern."
                    ),
                    recommendation=(
                        "Block source IP. Review all targeted accounts for compromise. "
                        "Enable conditional access policies. Deploy MFA across all accounts."
                    ),
                    mitre_attack=get_mitre_mapping("MULTI_ACCOUNT_FAILURES"),
                    evidence_events=window_evs,
                    source_ip=ip,
                    targeted_accounts=sorted(usernames),
                    account_count=len(usernames),
                    attempt_count=len(window_evs),
                evidence_source_complete=True))
                # CLUESTREAM fix (AUD-DET-09): continue to the next non-overlapping burst.
                _w.skip_to(j)
                continue

    return alerts


def detect_account_creation(events: list) -> List[Dict]:
    """ACCOUNT_CREATED — New account provisioned."""
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("account_created", "cloud_account_created"):
            username = d.get("username") or d.get("target_username") or "Unknown"
            alerts.append(_make_alert(
                alert_type="ACCOUNT_CREATED",
                name="New Account Created",
                severity="MEDIUM",
                confidence=70,
                description=f"Account creation detected for user '{username}'",
                rationale=(
                    f"A new account '{username}' was provisioned. This may indicate "
                    f"legitimate IT activity or adversarial persistence via account creation."
                ),
                recommendation=(
                    "Verify account creation was authorized. Review who created the account. "
                    "Confirm account purpose and access scope."
                ),
                mitre_attack={"id": "T1136.001", "name": "Create Account: Local Account",
                              "tactic": "Persistence", "url": "https://attack.mitre.org/techniques/T1136/001/"},
                evidence_events=[ev],
                username=username,
                source_ip=d.get("source_ip"),
            evidence_source_complete=True))
    return alerts


def detect_account_deletion(events: list) -> List[Dict]:
    """ACCOUNT_DELETED — Account removal detected."""
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") == "account_deleted":
            username = d.get("username") or "Unknown"
            alerts.append(_make_alert(
                alert_type="ACCOUNT_DELETED",
                name="Account Deleted",
                severity="MEDIUM",
                confidence=70,
                description=f"Account deletion detected for user '{username}'",
                rationale=(
                    "Account deletion may indicate evidence destruction or cleanup after "
                    "malicious activity. Adversaries may delete created accounts to cover tracks."
                ),
                recommendation=(
                    "Verify deletion was authorized. Review all activity by this account "
                    "prior to deletion. Check for privilege escalation or data exfiltration."
                ),
                mitre_attack={"id": "T1531", "name": "Account Access Removal",
                              "tactic": "Impact", "url": "https://attack.mitre.org/techniques/T1531/"},
                evidence_events=[ev],
                username=username,
            evidence_source_complete=True))
    return alerts


def detect_impossible_travel(events: list) -> List[Dict]:
    """IMPOSSIBLE_TRAVEL — heuristic: one user authenticates from two different PUBLIC IPs within 60 minutes.

    There is no GeoIP data, so distance is never computed: VPN/mobile switches will also match (see docs).
    """
    # NOTE: Without GeoIP database, we flag distinct public IPs as suspicious travel.
    # This is documented as heuristic only.
    by_user: Dict[str, list] = defaultdict(list)
    alerts = []

    for ev in events:
        d = _ev_to_dict(ev)
        if (d.get("event_type") == "authentication_success"
                and d.get("username")
                and d.get("source_ip")
                and _ts(ev)):
            by_user[d["username"]].append(ev)

    for user, evs in by_user.items():
        if len(evs) < 2:
            continue
        evs, evs_ts = _sort_with_ts(evs)

        for i in range(1, len(evs)):
            prev = _ev_to_dict(evs[i - 1])
            curr = _ev_to_dict(evs[i])
            prev_ip = prev.get("source_ip", "")
            curr_ip = curr.get("source_ip", "")
            if prev_ip == curr_ip:
                continue
            # Both must be distinct public IPs
            try:
                pa = ip_address(prev_ip)
                ca = ip_address(curr_ip)
                if pa.is_private or ca.is_private:
                    continue
            except ValueError:
                continue

            t_prev = _ts(evs[i - 1])
            t_curr = _ts(evs[i])
            delta_mins = (t_curr - t_prev).total_seconds() / 60
            if delta_mins < 60:  # Less than 60 minutes between different public IPs
                alerts.append(_make_alert(
                    alert_type="IMPOSSIBLE_TRAVEL",
                    name="Impossible Travel — Rapid Location Change",
                    severity="HIGH",
                    confidence=55,
                    description=(
                        f"User '{user}' authenticated from {prev_ip} then {curr_ip} "
                        f"within {delta_mins:.0f} minutes (different public IPs)"
                    ),
                    rationale=(
                        f"User '{user}' authenticated from two distinct public IPs "
                        f"({prev_ip} → {curr_ip}) within {delta_mins:.0f} minutes. "
                        f"Without GeoIP data, this is flagged as a heuristic anomaly. "
                        f"Actual distance cannot be verified without GeoIP."
                    ),
                    recommendation=(
                        "Verify with the user whether both sessions were legitimate. "
                        "Consider deploying GeoIP-aware authentication. "
                        "Review all actions in both sessions."
                    ),
                    mitre_attack=get_mitre_mapping("IMPOSSIBLE_TRAVEL"),
                    evidence_events=[evs[i - 1], evs[i]],
                    username=user,
                    prev_ip=prev_ip,
                    curr_ip=curr_ip,
                    delta_minutes=round(delta_mins, 1),
                evidence_source_complete=True))
                break

    return alerts


def detect_vpn_bruteforce(events: list, threshold: int = 5, window_minutes: int = 5) -> List[Dict]:
    """VPN_BRUTE_FORCE — Auth failures on VPN service."""
    by_ip: Dict[str, list] = defaultdict(list)
    alerts = []
    seen: Set[str] = set()
    window = timedelta(minutes=window_minutes)

    for ev in events:
        d = _ev_to_dict(ev)
        svc = str(d.get("service", "")).lower()
        raw = d.get("raw", "").lower()
        is_vpn = "vpn" in svc or "vpn" in raw or "openvpn" in raw or "anyconnect" in raw
        if (d.get("event_type") == "authentication_failure" and is_vpn
                and d.get("source_ip") and _ts(ev)):
            by_ip[d["source_ip"]].append(ev)

    for ip, evs in by_ip.items():
        evs, evs_ts = _sort_with_ts(evs)
        _w = _Windows(evs_ts, window)
        for i, j, t0, _cnt in _w:
            if _cnt < threshold:
                continue
            w_evs = evs[i:j]
            if len(w_evs) >= threshold:
                key = f"vpn:{ip}:{_isoformat(t0)}"
                if key in seen:
                    continue
                seen.add(key)
                _w.skip_to(j)
                alerts.append(_make_alert(
                    alert_type="VPN_BRUTE_FORCE",
                    name="VPN Brute-Force Authentication",
                    severity="MEDIUM",
                    confidence=70,
                    description=(
                        f"{len(w_evs)} VPN auth failures from {ip} within {window_minutes} minutes"
                    ),
                    rationale=(
                        "Repeated VPN authentication failures suggest credential brute-forcing. "
                        "VPN access grants network-level access and is a high-value target."
                    ),
                    recommendation=(
                        "Block source IP at firewall. Enable MFA on VPN. "
                        f"Review VPN logs for successful connections from {ip}."
                    ),
                    mitre_attack=get_mitre_mapping("VPN_BRUTE_FORCE"),
                    evidence_events=w_evs,
                    source_ip=ip,
                    failed_attempts=len(w_evs),
                evidence_source_complete=True))
                # CLUESTREAM fix (AUD-DET-09): keep looking for later VPN bursts.
                continue

    return alerts
