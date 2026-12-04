"""Network detections: port scanning and data exfiltration volume."""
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
    _who,
    _sort_with_ts,
    _ts,
)


def detect_port_scan(events: list, threshold: int = 10, window_minutes: int = 2) -> List[Dict]:
    """PORT_SCAN — Single source contacting many distinct ports."""
    by_ip: Dict[str, list] = defaultdict(list)
    alerts = []
    seen: Set[str] = set()
    window = timedelta(minutes=window_minutes)

    for ev in events:
        d = _ev_to_dict(ev)
        if (d.get("event_type") in ("firewall_connection", "network_connection")
                and d.get("source_ip")
                and d.get("port")
                and _ts(ev)):
            by_ip[d["source_ip"]].append(ev)

    for ip, evs in by_ip.items():
        evs, evs_ts = _sort_with_ts(evs)
        _w = _Windows(evs_ts, window, keys=[_ev_to_dict(e).get("port") for e in evs])
        for i, j, t0, _cnt in _w:
            if _cnt < threshold:
                continue
            w_evs = evs[i:j]
            ports = set(_ev_to_dict(e).get("port") for e in w_evs)
            if len(ports) >= threshold:
                key = f"scan:{ip}:{_isoformat(t0)}"
                if key in seen:
                    continue
                seen.add(key)
                _w.skip_to(j)
                alerts.append(_make_alert(
                    alert_type="PORT_SCAN",
                    name="Network Port Scan Detected",
                    severity="MEDIUM",
                    confidence=75,
                    description=(
                        f"IP {ip} contacted {len(ports)} distinct ports "
                        f"within {window_minutes} minutes"
                    ),
                    rationale=(
                        f"Source {ip} generated connection attempts across {len(ports)} unique "
                        f"ports — consistent with automated network reconnaissance."
                    ),
                    recommendation=(
                        "Block source IP at firewall. Alert on the target host. "
                        "Review which services are exposed. Enable port-scan detection in IDS."
                    ),
                    mitre_attack=get_mitre_mapping("PORT_SCAN"),
                    evidence_events=w_evs[:10],
                    source_ip=ip,
                    port_count=len(ports),
                    ports_scanned=sorted([p for p in ports if p])[:20],
                evidence_source_complete=True, evidence_identity_events=w_evs))
                # CLUESTREAM fix (AUD-DET-09): continue with the next non-overlapping window.
                continue

    return alerts


def detect_large_data_exfiltration(events: list, threshold_bytes: int = 50_000_000) -> List[Dict]:
    """LARGE_DATA_EXFIL — Unusually large data transfers."""
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        extra = d.get("extra", {})
        raw = d.get("raw", "")
        bytes_sent = extra.get("bytes_sent") or extra.get("bytes") or extra.get("size")
        if bytes_sent is None:
            # Try to extract from raw
            m = re.search(r"\b(\d{7,})\s*bytes?\b", raw, re.I)
            if m:
                bytes_sent = int(m.group(1))

        try:
            bytes_sent = int(bytes_sent)
        except (TypeError, ValueError):
            continue

        if bytes_sent >= threshold_bytes:
            alerts.append(_make_alert(
                alert_type="LARGE_DATA_EXFIL",
                name="Large Data Transfer — Potential Exfiltration",
                severity="HIGH",
                confidence=55,
                description=(
                    f"Large outbound transfer of {bytes_sent:,} bytes from "
                    f"{_who(d)}"
                ),
                rationale=(
                    f"Data transfer of {bytes_sent:,} bytes exceeds the threshold of "
                    f"{threshold_bytes:,} bytes. This may indicate data exfiltration. "
                    f"Note: large legitimate transfers are possible — investigate context."
                ),
                recommendation=(
                    "Review the destination of the transfer. Identify the user/process. "
                    "Check for staging indicators. Verify with data owner if transfer was authorized."
                ),
                mitre_attack={"id": "T1030", "name": "Data Transfer Size Limits",
                              "tactic": "Exfiltration",
                              "url": "https://attack.mitre.org/techniques/T1030/"},
                evidence_events=[ev],
                source_ip=d.get("source_ip"),
                bytes_transferred=bytes_sent,
            evidence_source_complete=True))

    return alerts
