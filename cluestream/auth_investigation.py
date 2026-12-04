"""Authentication investigation helpers (SSH, VPN, web login, cloud sign-in).

This module builds *investigation views* over already-normalised events. It
does not create alerts, so it cannot duplicate detections produced by
:mod:`cluestream.detections.authentication`. All findings state observed facts;
inferences are labelled as such and never presented as confirmed compromise.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Any, Dict, Iterable, List

from .detections._common import _ev_to_dict, _isoformat, _ts

_FAILURE = "authentication_failure"
_SUCCESS = "authentication_success"
_UNKNOWN = "unknown"


def _as_dicts(events: Iterable[Any]) -> List[Dict[str, Any]]:
    return [_ev_to_dict(ev) for ev in events]


def _who(d: Dict[str, Any]) -> str:
    return str(d.get("username") or d.get("target_username") or _UNKNOWN)


def _where(d: Dict[str, Any]) -> str:
    return str(d.get("source_ip") or _UNKNOWN)


def _evidence_ref(d: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "source_file": d.get("source_file", ""),
        "line_number": d.get("line_number", 0),
        "timestamp": _isoformat(_ts(d)),
        "event_type": d.get("event_type", ""),
        "raw_preview": str(d.get("raw", d.get("raw_line", "")))[:200],
    }


def _sorted(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(events, key=lambda d: (_ts(d) is None, _ts(d) or datetime_min()))


def datetime_min():
    from datetime import datetime, timezone
    return datetime.min.replace(tzinfo=timezone.utc)


def authentication_timeline(events: Iterable[Any]) -> List[Dict[str, Any]]:
    """Chronological view of authentication events with evidence references."""
    rows = []
    for d in _as_dicts(events):
        if d.get("event_type") not in (_FAILURE, _SUCCESS):
            continue
        rows.append({
            "timestamp": _isoformat(_ts(d)),
            "event_type": d.get("event_type"),
            "outcome": "success" if d.get("event_type") == _SUCCESS else "failure",
            "source_ip": d.get("source_ip"),
            "username": _who(d),
            "service": d.get("service"),
            "host": d.get("hostname") or d.get("dest_ip"),
            "evidence": _evidence_ref(d),
        })
    rows.sort(key=lambda r: (r["timestamp"] is None, str(r["timestamp"] or "")))
    return rows


def investigate_source_ip(events: Iterable[Any], ip: str) -> Dict[str, Any]:
    """Summarise all authentication activity from one source IP."""
    matched = [d for d in _as_dicts(events)
               if d.get("event_type") in (_FAILURE, _SUCCESS) and str(d.get("source_ip") or "") == str(ip)]
    timeline = authentication_timeline(matched)
    failures = sum(1 for d in matched if d.get("event_type") == _FAILURE)
    successes = sum(1 for d in matched if d.get("event_type") == _SUCCESS)
    usernames = sorted({_who(d) for d in matched})
    return {
        "source_ip": str(ip),
        "total_events": len(matched),
        "failures": failures,
        "successes": successes,
        "unique_usernames": len(usernames),
        "usernames": usernames,
        "first_seen": timeline[0]["timestamp"] if timeline else None,
        "last_seen": timeline[-1]["timestamp"] if timeline else None,
        "timeline": timeline,
        "assessment": {
            "observed": f"{failures} failure(s), {successes} success(s) across {len(usernames)} account(s).",
            "inference": (
                "Repeated failures followed by success may indicate a successful password guessing attack; "
                "verify with the account owner before concluding compromise."
                if failures and successes else "No inference drawn from insufficient evidence."
            ),
        },
    }


def investigate_username(events: Iterable[Any], username: str) -> Dict[str, Any]:
    """Summarise all authentication activity for one account."""
    matched = []
    for d in _as_dicts(events):
        if d.get("event_type") not in (_FAILURE, _SUCCESS):
            continue
        if str(username).lower() in (_who(d).lower(), str(d.get("successful_username") or "").lower()):
            matched.append(d)
    timeline = authentication_timeline(matched)
    ips = sorted({_where(d) for d in matched})
    failures = sum(1 for d in matched if d.get("event_type") == _FAILURE)
    successes = sum(1 for d in matched if d.get("event_type") == _SUCCESS)
    return {
        "username": str(username),
        "total_events": len(matched),
        "failures": failures,
        "successes": successes,
        "unique_source_ips": len(ips),
        "source_ips": ips,
        "first_seen": timeline[0]["timestamp"] if timeline else None,
        "last_seen": timeline[-1]["timestamp"] if timeline else None,
        "timeline": timeline,
        "assessment": {
            "observed": f"{failures} failure(s) and {successes} success(s) from {len(ips)} source IP(s).",
            "inference": (
                "Many distinct sources targeting one account is consistent with distributed guessing; "
                "legitimate distributed access (VPN, mobile) is also possible."
                if len(ips) >= 3 else "No distributed-access inference from the observed sources."
            ),
        },
    }


def find_suspicious_patterns(
    events: Iterable[Any],
    *,
    failure_threshold: int = 3,
    window_minutes: int = 10,
    max_evidence: int = 10,
) -> List[Dict[str, Any]]:
    """Describe authentication patterns worth investigating, deduplicated.

    Returns *descriptions*, not alerts. Each pattern names its supporting
    evidence and distinguishes what was observed from what is inferred.
    """
    if failure_threshold < 1 or window_minutes <= 0:
        raise ValueError("failure_threshold must be >= 1 and window_minutes > 0")
    auth = [d for d in _as_dicts(events) if d.get("event_type") in (_FAILURE, _SUCCESS)]
    patterns: List[Dict[str, Any]] = []
    seen: set = set()
    window = timedelta(minutes=window_minutes)

    by_ip: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    by_user: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for d in auth:
        if d.get("source_ip"):
            by_ip[str(d["source_ip"])].append(d)
        if _who(d) != _UNKNOWN:
            by_user[_who(d)].append(d)

    def add(key, kind, subject, evidence, observed, inference, confidence_label):
        if key in seen:
            return
        seen.add(key)
        patterns.append({
            "pattern_id": kind + ":" + str(subject),
            "pattern": kind,
            "subject": subject,
            "observed": observed,
            "inference": inference,
            "confidence": confidence_label,
            "evidence_count": len(evidence),
            "evidence": [_evidence_ref(d) for d in evidence[:max_evidence]],
        })

    # Repeated failures from one source; and failures followed by a success.
    for ip, items in by_ip.items():
        items = _sorted(items)
        for anchor in items:
            if anchor.get("event_type") != _FAILURE:
                continue
            t0 = _ts(anchor)
            if t0 is None:
                continue
            burst = [d for d in items
                     if d.get("event_type") == _FAILURE and _ts(d) is not None
                     and timedelta(0) <= _ts(d) - t0 <= window]
            if len(burst) >= failure_threshold:
                add((ip, t0.isoformat(), "repeated_failures"), "repeated_failures", ip, burst,
                    f"{len(burst)} authentication failures from {ip} within {window_minutes} minutes.",
                    "Possible automated password guessing; confirm with account owners.",
                    "observed" if len(burst) >= failure_threshold * 2 else "moderate")
                break
        for idx, item in enumerate(items):
            if item.get("event_type") != _SUCCESS:
                continue
            t1 = _ts(item)
            if t1 is None:
                continue
            prior = [d for d in items[:idx]
                     if d.get("event_type") == _FAILURE and _ts(d) is not None
                     and timedelta(0) <= t1 - _ts(d) <= window]
            if len(prior) >= failure_threshold:
                add((ip, t1.isoformat(), "failure_then_success"), "failure_then_success", ip,
                    prior + [item],
                    f"Success from {ip} after {len(prior)} failures within {window_minutes} minutes.",
                    "May indicate a successful guessing attack; verify the session before concluding.",
                    "moderate")

    # Many usernames from one source (password-spray shape).
    for ip, items in by_ip.items():
        failures = [d for d in items if d.get("event_type") == _FAILURE and _who(d) != _UNKNOWN]
        usernames = {_who(d) for d in failures}
        if len(usernames) >= failure_threshold:
            add(("spray", ip), "multiple_usernames_from_source", ip, failures,
                f"Source {ip} produced failures for {len(usernames)} distinct usernames.",
                "Consistent with password spraying; shared NAT/proxy is an alternative explanation.",
                "moderate")

    # Many sources targeting one account.
    for user, items in by_user.items():
        failures = [d for d in items if d.get("event_type") == _FAILURE and d.get("source_ip")]
        ips = {str(d["source_ip"]) for d in failures}
        if len(ips) >= failure_threshold:
            add(("multi_source", user), "multiple_sources_targeting_account", user, failures,
                f"Account '{user}' saw failures from {len(ips)} distinct source IPs.",
                "Consistent with distributed guessing; verify whether the sources are authorised.",
                "moderate")

    patterns.sort(key=lambda p: (p["pattern"], str(p["subject"])))
    return patterns


def authentication_incident_summary(
    events: Iterable[Any],
    *,
    failure_threshold: int = 3,
    window_minutes: int = 10,
) -> Dict[str, Any]:
    """Human-readable authentication investigation summary with no new alerts."""
    timeline = authentication_timeline(events)
    patterns = find_suspicious_patterns(
        events, failure_threshold=failure_threshold, window_minutes=window_minutes)
    failures = sum(1 for r in timeline if r["outcome"] == "failure")
    successes = sum(1 for r in timeline if r["outcome"] == "success")
    return {
        "event_count": len(timeline),
        "failures": failures,
        "successes": successes,
        "unique_source_ips": len({r["source_ip"] for r in timeline if r["source_ip"]}),
        "unique_usernames": len({r["username"] for r in timeline if r["username"] != _UNKNOWN}),
        "first_seen": timeline[0]["timestamp"] if timeline else None,
        "last_seen": timeline[-1]["timestamp"] if timeline else None,
        "patterns": patterns,
        "summary": (
            f"Reviewed {len(timeline)} authentication event(s): {failures} failure(s), "
            f"{successes} success(es), {len(patterns)} pattern(s) worth investigating."
        ),
        "limitations": [
            "This is an investigation view, not an alert source; no detections are duplicated.",
            "Inferences are investigative leads and are not proof of compromise.",
            "Events without a parseable timestamp appear last in the timeline.",
        ],
    }
