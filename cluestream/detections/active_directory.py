"""Active Directory detections: Kerberos abuse and privilege changes."""
from __future__ import annotations

from collections import defaultdict
from typing import Dict, List

from ..core.constants import EVIDENCE_NOT_OBSERVED
from ..mitre import get_mitre_mapping
from ._common import (
    _Windows,
    _ev_to_dict,
    _make_alert,
    _sort_with_ts,
    _ts,
)


def detect_kerberoasting(events: list, threshold: int = 3) -> List[Dict]:
    """KERBEROASTING — Multiple Kerberos TGS requests (Event 4769) for RC4 encrypted tickets."""
    tgs_by_user: Dict[str, list] = defaultdict(list)
    alerts = []

    rc4_by_user: Dict[str, bool] = defaultdict(bool)
    for ev in events:
        d = _ev_to_dict(ev)
        raw = d.get("raw", "").lower()
        ec = str(d.get("extra", {}).get("event_code", ""))
        rc4_seen = "rc4" in raw or "0x17" in raw or str(
            (d.get("extra", {}) or {}).get("ticket_encryption", "")
        ).lower() in ("rc4", "0x17")
        is_tgs = (
            d.get("event_type") == "kerberos_ticket_request"
            or ec == "4769"
            or "kerberos" in raw and "ticket" in raw and rc4_seen
        )
        if is_tgs:
            user = d.get("username") or "unknown"
            tgs_by_user[user].append(ev)
            rc4_by_user[user] = rc4_by_user[user] or rc4_seen

    for user, evs in tgs_by_user.items():
        if len(evs) >= threshold:
            # Only claim RC4 when the evidence actually says so: a 4769 alone
            # does not disclose the ticket encryption type.
            rc4_note = " (RC4 encryption)" if rc4_by_user[user] else " (encryption type not stated in evidence)"
            rationale_note = ("using RC4 encryption. " if rc4_by_user[user]
                              else "with an encryption type not disclosed by the log. ")
            alerts.append(_make_alert(
                alert_type="KERBEROASTING",
                name="Kerberoasting — TGS Enumeration",
                severity="HIGH",
                confidence=75,
                description=(
                    f"User '{user}' requested {len(evs)} Kerberos service tickets "
                    f"{rc4_note} — possible Kerberoasting activity"
                ),
                rationale=(
                    f"Multiple TGS-REQ events observed for user '{user}' {rationale_note}"
                    f"Adversaries request service tickets to crack offline using tools like Rubeus "
                    f"or Impacket's GetSPN."
                ),
                recommendation=(
                    "Audit service accounts with SPNs. Set long random passwords for service accounts. "
                    "Enforce AES-only encryption for Kerberos. Monitor for offline ticket cracking "
                    "attempts using network IDS."
                ),
                mitre_attack=get_mitre_mapping("KERBEROASTING"),
                evidence_events=evs,
                username=user,
                ticket_count=len(evs),
            evidence_source_complete=True))

    return alerts


def detect_asrep_roasting(events: list, repeat_threshold: int = 3, window_minutes: int = 10) -> List[Dict]:
    """ASREP_ROASTING — AS-REQ without pre-authentication (Event 4768).

    A 4768 that records PreAuthType 0 is decisive. When the log does not carry PreAuthType, a single successful TGT request is
    normal; only repeated AS-REQs for one account within the window, or text that says "without pre-authentication", count.
    """
    from collections import defaultdict
    from datetime import timedelta
    alerts: List[Dict] = []
    undecided: Dict[str, list] = defaultdict(list)
    for ev in events:
        d = _ev_to_dict(ev)
        raw = d.get("raw", "").lower()
        ex = d.get("extra", {}) or {}
        ec = str(ex.get("event_code", ""))
        is_4768 = d.get("event_type") == "kerberos_preauth" or ec == "4768"
        pre = str(ex.get("preauthtype", "")).strip().lower()
        # The textual hint is only admissible on a Kerberos event: an arbitrary
        # log line containing the substring "asrep" is not evidence of roasting.
        kerberos_event = is_4768 or d.get("event_type") in ("kerberos_asreq", "kerberos_tgt_request")
        text_hit = kerberos_event and (
            ("as-req" in raw and "preauthentication" in raw) or "asrep" in raw
        )
        decisive = is_4768 and pre in ("0", "0x0")
        if decisive or text_hit:
            alerts.append(_asrep_alert(d, ev))
        elif is_4768 and pre == "":
            undecided[d.get("username") or "unknown"].append(ev)
    for user, evs in undecided.items():
        evs, times = _sort_with_ts([e for e in evs if _ts(e)])
        w = _Windows(times, timedelta(minutes=window_minutes))
        for i, j, _t0, cnt in w:
            if cnt >= repeat_threshold:
                w.skip_to(j)
                alerts.append(_asrep_alert(_ev_to_dict(evs[i]), evs[i:j], count=cnt))
    return alerts


def _asrep_alert(d, evidence, count: int = 1) -> Dict:
    user = d.get("username") or "unknown"
    return _make_alert(
        alert_type="ASREP_ROASTING",
        name="AS-REP Roasting — Pre-auth Disabled Account",
        severity="HIGH",
        confidence=72 if count == 1 else 65,
        description=(f"AS-REQ without pre-authentication detected for '{user}' — possible ASREP Roasting attack"
                     if count == 1 else f"{count} repeated AS-REQ (4768) requests for '{user}' — possible ASREP Roasting attack"),
        rationale=("ASREP Roasting targets accounts with 'Do not require Kerberos preauthentication' "
                   "to obtain crackable AS-REP hashes offline."),
        recommendation=("Enable Kerberos pre-authentication on all accounts. Reset the password of the targeted "
                        "account and review who requested the tickets."),
        mitre_attack=get_mitre_mapping("ASREP_ROASTING"),
        evidence_events=evidence if isinstance(evidence, list) else [evidence],
        username=d.get("username"),
        source_ip=d.get("source_ip"),
    evidence_source_complete=True)


def detect_privilege_escalation_ad(events: list) -> List[Dict]:
    """AD_PRIVILEGE_ESCALATION — Group membership changes to privileged groups."""
    alerts = []
    priv_groups = {
        "domain admins", "enterprise admins", "schema admins",
        "administrators", "account operators", "backup operators",
        "print operators", "server operators", "group policy creator owners",
    }

    for ev in events:
        d = _ev_to_dict(ev)
        raw = d.get("raw", "").lower()
        ec = str(d.get("extra", {}).get("event_code", ""))
        is_group_change = (
            d.get("event_type") == "group_membership_change"
            or ec in ("4728", "4732", "4756")
            or "member added" in raw
        )
        if not is_group_change:
            continue

        group_name = ""
        for grp in priv_groups:
            if grp in raw:
                group_name = grp
                break

        # CLUESTREAM fix (AUD-DET-07): a membership change in an unidentified or
        # non-privileged group is not evidence of privilege escalation. Emitting a
        # CRITICAL "Privileged Group Membership Change" in that case is both a false
        # positive and a misleading forensic claim.
        if not group_name:
            continue

        alerts.append(_make_alert(
            alert_type="AD_PRIVILEGE_ESCALATION",
            name="Privileged Group Membership Change",
            severity="CRITICAL",
            confidence=85,
            description=(
                f"User added to privileged group"
                f"{': ' + group_name if group_name else ''}"
            ),
            rationale=(
                "Adding accounts to privileged Active Directory groups is a common "
                "privilege escalation technique used to establish persistence with "
                "elevated access."
            ),
            recommendation=(
                "Immediately review who authorized this change. Verify the account added. "
                "Remove from group if unauthorized. Enable AD audit logging and alerting "
                "for privileged group changes."
            ),
            mitre_attack=get_mitre_mapping("AD_PRIVILEGE_ESCALATION"),
            evidence_events=[ev],
            username=d.get("username"),
            hostname=d.get("hostname"),
            target_group=group_name or EVIDENCE_NOT_OBSERVED,
        evidence_source_complete=True))

    return alerts


def detect_s4u_abuse(events: list) -> List[Dict]:
    """S4U_ABUSE — Service-for-User Kerberos delegation abuse."""
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        raw = d.get("raw", "").lower()
        if ("s4u2self" in raw or "s4u2proxy" in raw or
                ("transited services" in raw and "constrained" in raw)):
            alerts.append(_make_alert(
                alert_type="S4U_ABUSE",
                name="Kerberos S4U Delegation Abuse",
                severity="HIGH",
                confidence=65,
                description="Kerberos S4U delegation activity detected — possible privilege abuse",
                rationale=(
                    "S4U2Self/S4U2Proxy abuse allows attackers to impersonate other users "
                    "via unconstrained or constrained delegation. This can lead to domain "
                    "privilege escalation."
                ),
                recommendation=(
                    "Audit all accounts with delegation enabled. Restrict delegation "
                    "to specific services. Remove unconstrained delegation. "
                    "Use Protected Users security group for privileged accounts."
                ),
                mitre_attack=get_mitre_mapping("S4U_ABUSE"),
                evidence_events=[ev],
                username=d.get("username"),
            evidence_source_complete=True))
    return alerts
