"""Cloud detections: console brute force and persistence actions."""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Dict, List, Set

from ..mitre import get_mitre_mapping
from ..severity import calculate_severity
from ._common import (
    _Windows,
    _ev_to_dict,
    _isoformat,
    _make_alert,
    _who,
    _sort_with_ts,
    _ts,
)


def detect_cloud_bruteforce(events: list, threshold: int = 4, window_minutes: int = 5) -> List[Dict]:
    """CLOUD_BRUTE_FORCE — Repeated cloud console login failures."""
    by_ip: Dict[str, list] = defaultdict(list)
    alerts = []
    seen: Set[str] = set()
    window = timedelta(minutes=window_minutes)

    for ev in events:
        d = _ev_to_dict(ev)
        if (d.get("event_type") == "authentication_failure"
                and d.get("service") in ("cloud", "aws", "azure", "gcp")
                and d.get("source_ip")
                and _ts(ev)):
            by_ip[d["source_ip"]].append(ev)

    for ip, evs in by_ip.items():
        evs, evs_ts = _sort_with_ts(evs)
        _w = _Windows(evs_ts, window)
        for i, j, t0, _cnt in _w:
            if _cnt < threshold:
                continue
            w_evs = evs[i:j]
            if len(w_evs) >= threshold:
                key = f"cloud:{ip}:{_isoformat(t0)}"
                if key in seen:
                    continue
                seen.add(key)
                _w.skip_to(j)
                sev = calculate_severity("CLOUD_BRUTE_FORCE", {"failed_attempts": len(w_evs)})
                alerts.append(_make_alert(
                    alert_type="CLOUD_BRUTE_FORCE",
                    name="Cloud Console Brute-Force",
                    severity=sev,
                    confidence=78,
                    description=(
                        f"{len(w_evs)} cloud authentication failures from {ip} "
                        f"within {window_minutes} minutes"
                    ),
                    rationale=(
                        f"Repeated cloud console login failures from {ip}. "
                        f"This may indicate credential stuffing or brute-force "
                        f"targeting cloud management interfaces."
                    ),
                    recommendation=(
                        "Block source IP at cloud WAF. Enable MFA on all cloud accounts. "
                        "Review CloudTrail/audit logs for the targeted accounts. "
                        "Alert on unusual login geography."
                    ),
                    mitre_attack=get_mitre_mapping("CLOUD_BRUTE_FORCE"),
                    evidence_events=w_evs,
                    source_ip=ip,
                    failed_attempts=len(w_evs),
                evidence_source_complete=True))
                # CLUESTREAM fix (AUD-DET-09): continue with the next non-overlapping window.
                continue

    return alerts


def detect_cloud_persistence(events: list) -> List[Dict]:
    """CLOUD_PERSISTENCE — Backdoor account / access key creation after compromise."""
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        etype = d.get("event_type", "")
        raw = d.get("raw", "").lower()
        extra = d.get("extra", {})
        event_name = str(extra.get("event_name", "")).lower()

        is_persist = (
            etype in ("cloud_persistence", "cloud_account_created", "cloud_privilege_change")
            or "createaccesskey" in event_name
            or "createuser" in event_name and "backdoor" in raw
            or "putuserpolicy" in event_name
            or "attachrolepolicy" in event_name
        )
        if is_persist:
            alerts.append(_make_alert(
                alert_type="CLOUD_PERSISTENCE",
                name="Cloud Persistence — Backdoor Account / Policy Change",
                severity="CRITICAL",
                confidence=80,
                description=(
                    f"Cloud persistence event: {etype} from {_who(d)}"
                ),
                rationale=(
                    "Creation of IAM users, access keys, or broad policy attachments "
                    "following a compromise indicate persistence establishment. "
                    "Adversaries use these to maintain access after initial credentials are changed."
                ),
                recommendation=(
                    "Revoke all newly created access keys and accounts. "
                    "Review and rollback policy changes. Enable CloudTrail alerting. "
                    "Rotate all credentials. Conduct full cloud account audit."
                ),
                mitre_attack=get_mitre_mapping("CLOUD_PERSISTENCE"),
                evidence_events=[ev],
                source_ip=d.get("source_ip"),
                username=d.get("username"),
            evidence_source_complete=True))
    return alerts
