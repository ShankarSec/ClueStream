"""DNS detections: tunnelling-style query bursts."""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta
from typing import Dict, List, Set

from ..mitre import get_mitre_mapping
from ._common import (
    _Windows,
    _ev_to_dict,
    _isoformat,
    _make_alert,
    _sort_with_ts,
    _ts,
)


def detect_dns_tunneling(events: list, threshold: int = 5, window_minutes: int = 2) -> List[Dict]:
    """DNS_TUNNELING — High-frequency DNS queries with long/random subdomain names."""
    by_ip: Dict[str, list] = defaultdict(list)
    alerts = []
    seen: Set[str] = set()
    window = timedelta(minutes=window_minutes)

    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("dns_query", "dns_event") and d.get("source_ip") and _ts(ev):
            by_ip[d["source_ip"]].append(ev)

    def _is_suspicious_domain(domain: str) -> bool:
        """High entropy or long subdomain label."""
        if not domain:
            return False
        parts = domain.split(".")
        if not parts:
            return False
        sub = parts[0]
        # Long subdomain (>15 chars) or looks encoded/pseudorandom (≥3 digits or mixed entropy)
        if len(sub) > 15:
            return True
        if len(re.findall(r"\d", sub)) >= 3 and len(sub) >= 8:
            return True
        return False

    for ip, evs in by_ip.items():
        evs, evs_ts = _sort_with_ts(evs)
        _w = _Windows(evs_ts, window, weights=[1 if _is_suspicious_domain(_ev_to_dict(e).get("extra", {}).get("domain", "")) else 0 for e in evs])
        for i, j, t0, _cnt in _w:
            if (j - i) < threshold or _cnt < threshold // 2:
                continue
            w_evs = evs[i:j]
            if len(w_evs) < threshold:
                continue
            domains = [_ev_to_dict(e).get("extra", {}).get("domain", "") for e in w_evs]
            suspicious = [d for d in domains if _is_suspicious_domain(d)]
            if len(suspicious) < threshold // 2:
                continue

            key = f"dns:{ip}:{_isoformat(t0)}"
            if key in seen:
                continue
            seen.add(key)
            _w.skip_to(j)

            alerts.append(_make_alert(
                alert_type="DNS_TUNNELING",
                name="DNS Tunneling — Suspicious High-Frequency Queries",
                severity="HIGH",
                confidence=70,
                description=(
                    f"IP {ip} generated {len(w_evs)} DNS queries in {window_minutes} minute(s) "
                    f"with {len(suspicious)} suspicious subdomains"
                ),
                rationale=(
                    f"High-frequency DNS queries with long/randomized subdomains from {ip} "
                    f"are consistent with DNS tunneling tools (dnscat2, iodine). "
                    f"DNS tunneling is used for C2 and data exfiltration."
                ),
                recommendation=(
                    "Block the queried domains at DNS level. Isolate the source host. "
                    "Analyze DNS query content for encoded data. "
                    "Deploy DNS anomaly detection (e.g., Zeek, DNS RPZ)."
                ),
                mitre_attack=get_mitre_mapping("DNS_TUNNELING"),
                evidence_events=w_evs[:10],
                source_ip=ip,
                query_count=len(w_evs),
                suspicious_domains=suspicious[:10],
            evidence_source_complete=True, evidence_identity_events=w_evs))
            # CLUESTREAM fix (AUD-DET-09): continue with the next non-overlapping window.
            continue

    return alerts
