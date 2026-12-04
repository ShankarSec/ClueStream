"""Cloud detections - Phase 2 enhancements.

Additional cloud-focused detections for AWS, Azure, GCP, and general cloud
infrastructure threats including credential abuse, resource manipulation,
and data exfiltration via cloud services.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Dict, List

from ..mitre import get_mitre_mapping
from ._common import _ev_to_dict, _make_alert, _sort_with_ts


def _events_by_source_ip(events: list) -> list:
    """Filter events that have a source_ip field."""
    out = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("source_ip"):
            out.append(ev)
    return out


def detect_cloud_console_login_from_new_location(events: list, window_minutes: int = 60, **kwargs) -> List[Dict]:
    """CLOUD_CONSOLE_LOGIN_NEW_LOCATION — Same user authenticates from two different public IPs
    within a short window (impossible travel for cloud console).
    """
    from ._common import _Windows

    by_user: Dict[str, list] = defaultdict(list)
    alerts: List[Dict] = []

    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("console_login", "cloud_login", "authentication_success") and d.get("source_ip"):
            by_user[d.get("username", "unknown")].append(ev)

    window = timedelta(minutes=window_minutes)
    for user, evs in by_user.items():
        if len(evs) < 2:
            continue
        evs, evs_ts = _sort_with_ts(evs)
        _w = _Windows(evs_ts, window)
        for i, j, t0, _cnt in _w:
            window_evs = evs[i:j]
            ips = {_ev_to_dict(e).get("source_ip") for e in window_evs if _ev_to_dict(e).get("source_ip")}
            if len(ips) >= 2:
                alerts.append(_make_alert(
                    alert_type="CLOUD_CONSOLE_LOGIN_NEW_LOCATION",
                    name="Cloud Console Login from New Location",
                    severity="HIGH",
                    confidence=75,
                    description=f"User logged into cloud console from {len(ips)} distinct source IPs within {window_minutes} minutes",
                    rationale=f"User accessed cloud console from multiple distinct source IPs ({', '.join(sorted(ips))}) within a short time window, suggesting possible credential compromise or shared credentials.",
                    recommendation="Verify the user's travel/location. Require MFA for all cloud console logins. Review CloudTrail/Audit logs for actions taken.",
                    mitre_attack=get_mitre_mapping("T1078"),
                    evidence_events=window_evs,
                    source_ip=",".join(sorted(ips)),
                    username=d.get("username"),
                    evidence_source_complete=True,
                ))
                _w.skip_to(j)
                break

    return alerts


def detect_cloud_access_key_created(events: list) -> List[Dict]:
    """CLOUD_ACCESS_KEY_CREATED — New access key created."""
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("access_key_created", "cloud_access_key_created"):
            alerts.append(_make_alert(
                alert_type="CLOUD_ACCESS_KEY_CREATED",
                name="Cloud Access Key Created",
                severity="MEDIUM",
                confidence=70,
                description=f"New access key created for user {d.get('username', 'unknown')}",
                rationale="New access key created, which could be used for programmatic access.",
                recommendation="Verify the key creation was authorized. Rotate access keys regularly.",
                mitre_attack=get_mitre_mapping("T1078"),
                evidence_events=[ev],
                source_ip=d.get("source_ip"),
                username=d.get("username"),
                evidence_source_complete=True,
            ))
    return alerts


def detect_cloud_iam_policy_attachment(events: list) -> List[Dict]:
    """CLOUD_IAM_POLICY_ATTACHMENT — High privilege IAM policy attached."""
    alerts = []
    high_risk_policies = ["AdministratorAccess", "PowerUserAccess", "FullAccess", "*"]
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("iam_policy_attached", "cloud_iam_policy_changed"):
            raw = d.get("raw", "")
            for policy in high_risk_policies:
                if policy.lower() in raw.lower():
                    alerts.append(_make_alert(
                        alert_type="CLOUD_IAM_POLICY_ATTACHMENT",
                        name="High Privilege IAM Policy Attached",
                        severity="HIGH",
                        confidence=80,
                        description=f"High privilege IAM policy '{policy}' attached",
                        rationale=f"A highly privileged IAM policy ({policy}) was attached, potentially granting excessive permissions.",
                        recommendation="Review the IAM policy attachment. Apply least privilege. Remove unnecessary permissions.",
                        mitre_attack=get_mitre_mapping("T1078"),
                        evidence_events=[ev],
                        source_ip=d.get("source_ip"),
                        evidence_source_complete=True,
                    ))
                    break
    return alerts


def detect_cloud_instance_launched_from_unusual_image(events: list) -> List[Dict]:
    """CLOUD_INSTANCE_LAUNCHED_UNUSUAL_IMAGE — EC2 instance launched from unusual image."""
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("instance_launched", "cloud_instance_launched"):
            image_id = d.get("image_id", "")
            if image_id and "ami-" in image_id.lower():
                alerts.append(_make_alert(
                    alert_type="CLOUD_INSTANCE_LAUNCHED_UNUSUAL_IMAGE",
                    name="EC2 Instance Launched from Unusual Image",
                    severity="MEDIUM",
                    confidence=60,
                    description=f"EC2 instance launched from image {image_id}",
                    rationale="EC2 instance launched from an image that may not be part of the standard golden image set.",
                    recommendation="Verify the AMI was authorized. Review what was launched from this instance.",
                    mitre_attack=get_mitre_mapping("T1136"),
                    evidence_events=[ev],
                    source_ip=d.get("source_ip"),
                    evidence_source_complete=True,
                ))
    return alerts


def detect_cloud_resource_deleted(events: list) -> List[Dict]:
    """CLOUD_RESOURCE_DELETED — Cloud resource deleted."""
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("evtx_parser", "pcap_parser"):
            continue
        if d.get("event_type") in ("cloud_resource_deleted", "resource_deleted"):
            alerts.append(_make_alert(
                alert_type="CLOUD_RESOURCE_DELETED",
                name="Cloud Resource Deleted",
                severity="HIGH",
                confidence=80,
                description=f"Cloud resource {d.get('resource', 'unknown')} deleted",
                rationale="Cloud resource deleted, which could indicate destructive activity or attempted evidence destruction.",
                recommendation="Verify the deletion was authorized. Check CloudTrail/Audit logs for who performed the deletion.",
                mitre_attack=get_mitre_mapping("T1485"),
                evidence_events=[ev],
                source_ip=d.get("source_ip"),
                evidence_source_complete=True,
            ))
    return alerts


def detect_cloud_s3_public_bucket(events: list) -> List[Dict]:
    """CLOUD_S3_PUBLIC_BUCKET — S3 bucket made publicly accessible."""
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("s3_bucket_policy_changed", "s3_bucket_acl_changed", "cloud_resource_changed"):
            raw = d.get("raw", "")
            if "public-read" in raw.lower() or "public-read-write" in raw.lower() or "AllUsers" in raw:
                alerts.append(_make_alert(
                    alert_type="CLOUD_S3_PUBLIC_BUCKET",
                    name="S3 Bucket Made Publicly Accessible",
                    severity="HIGH",
                    confidence=75,
                    description=f"S3 bucket {d.get('resource', 'unknown')} made publicly accessible",
                    rationale="An S3 bucket was configured with public read or read-write permissions, potentially exposing sensitive data to the internet.",
                    recommendation="Review S3 bucket policies and ACLs. Remove public access unless explicitly required. Enable S3 Block Public Access at the account level.",
                    mitre_attack=get_mitre_mapping("T1530"),
                    evidence_events=[ev],
                    source_ip=d.get("source_ip"),
                    evidence_source_complete=True,
                ))
    return alerts


def detect_cloud_iam_policy_change(events: list) -> List[Dict]:
    """CLOUD_IAM_POLICY_CHANGE — IAM policy change detected."""
    alerts = []
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("iam_policy_change", "cloud_iam_policy_changed"):
            alerts.append(_make_alert(
                alert_type="CLOUD_IAM_POLICY_CHANGE",
                name="Cloud IAM Policy Changed",
                severity="MEDIUM",
                confidence=70,
                description=f"IAM policy {d.get('policy_name', 'unknown')} changed by {d.get('username', 'unknown')}",
                rationale="IAM policy changes can grant excessive permissions or weaken security controls.",
                recommendation="Review IAM policy changes. Verify they were authorized. Apply least privilege.",
                mitre_attack=get_mitre_mapping("T1078"),
                evidence_events=[ev],
                source_ip=d.get("source_ip"),
                username=d.get("username"),
                evidence_source_complete=True,
            ))
    return alerts


def detect_cloud_resource_created_unusual(events: list) -> List[Dict]:
    """CLOUD_RESOURCE_CREATED_UNUSUAL — Cloud resource creation detected."""
    alerts = []
    sensitive_types = ["ec2_instance", "lambda_function", "azure_function", "gcp_function", "rds_instance"]
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("cloud_resource_created", "resource_created") and d.get("resource_type") in sensitive_types:
            alerts.append(_make_alert(
                alert_type="CLOUD_RESOURCE_CREATED_UNUSUAL",
                name=f"Cloud Resource Created: {d.get('resource_type', 'unknown')}",
                severity="LOW",
                confidence=50,
                description=f"Cloud resource {d.get('resource_name', 'unknown')} created",
                rationale=f"New cloud resource {d.get('resource_type', '')} created by {d.get('username', 'unknown')}. This could be legitimate or indicate unauthorized resource creation.",
                recommendation="Verify resource creation was authorized. Review resource configuration for security issues.",
                mitre_attack=get_mitre_mapping("T1136"),
                evidence_events=[ev],
                source_ip=d.get("source_ip"),
                evidence_source_complete=True,
            ))
    return alerts


def detect_dns_tunneling_enhanced(events: list, threshold: int = 20, window_minutes: int = 5) -> List[Dict]:
    """DNS_TUNNELING_ENHANCED — Enhanced DNS tunneling detection."""
    from ._common import _Windows

    by_ip: Dict[str, list] = defaultdict(list)
    alerts = []
    window = timedelta(minutes=window_minutes)

    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("dns_query", "dns_request", "dns_event") and d.get("source_ip"):
            domain = d.get("extra", {}).get("domain", "") or d.get("query", "")
            if domain and len(domain) > 50:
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
                    alert_type="DNS_TUNNELING",
                    name="DNS Tunneling Detected",
                    severity="HIGH",
                    confidence=70,
                    description=f"{len(window_evs)} DNS queries with long domain names from {ip} within {window_minutes} minutes",
                    rationale=f"High volume of DNS queries with unusually long domain names from {ip} suggests DNS tunneling for C2 or data exfiltration.",
                    recommendation="Block source IP at DNS resolver/firewall. Review DNS logs for queried domains. Implement DNS filtering.",
                    mitre_attack=get_mitre_mapping("T1071.004"),
                    evidence_events=window_evs[:20],
                    source_ip=ip,
                    query_count=len(window_evs),
                    evidence_source_complete=True,
                ))
                _w.skip_to(j)
                break

    return alerts


def detect_kerberos_golden_ticket(events: list) -> List[Dict]:
    """KERBEROS_GOLDEN_TICKET — Kerberos Golden Ticket detection."""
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


def detect_cloud_storage_access_from_new_region(events: list) -> List[Dict]:
    """CLOUD_RESOURCE_CREATED_UNUSUAL — Cloud resource creation detected."""
    alerts = []
    sensitive_types = ["ec2_instance", "lambda_function", "azure_function", "gcp_function", "rds_instance"]
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("cloud_resource_created", "resource_created") and d.get("resource_type") in sensitive_types:
            alerts.append(_make_alert(
                alert_type="CLOUD_RESOURCE_CREATED_UNUSUAL",
                name=f"Cloud Resource Created: {d.get('resource_type', 'unknown')}",
                severity="LOW",
                confidence=50,
                description=f"Cloud resource {d.get('resource_name', 'unknown')} created",
                rationale=f"New cloud resource {d.get('resource_type', '')} created by {d.get('username', 'unknown')}. This could be legitimate or indicate unauthorized resource creation.",
                recommendation="Verify resource creation was authorized. Review resource configuration for security issues.",
                mitre_attack=get_mitre_mapping("T1136"),
                evidence_events=[ev],
                source_ip=d.get("source_ip"),
                evidence_source_complete=True,
            ))
    return alerts


def detect_s3_exfiltration_pattern(events: list, threshold: int = 10, window_minutes: int = 60) -> List[Dict]:
    """CLOUD_S3_EXFILTRATION — S3 exfiltration pattern detected."""
    from ._common import _Windows

    by_ip: Dict[str, list] = defaultdict(list)
    alerts = []
    window = timedelta(minutes=window_minutes)

    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in ("s3_get_object", "s3_get", "cloud_storage_get", "cloud_storage_download") and d.get("source_ip"):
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
                    alert_type="CLOUD_S3_EXFILTRATION",
                    name="S3 Exfiltration Pattern Detected",
                    severity="HIGH",
                    confidence=75,
                    description=f"{len(window_evs)} S3 GET operations from {ip} within {window_minutes} minutes",
                    rationale=f"High volume of S3 GET operations from {ip} suggests potential data exfiltration.",
                    recommendation="Review accessed S3 objects. Block source IP if unauthorized access confirmed.",
                    mitre_attack=get_mitre_mapping("T1530"),
                    evidence_events=window_evs[:20],
                    source_ip=ip,
                    event_count=len(window_evs),
                    evidence_source_complete=True,
                ))
                _w.skip_to(j)
                break

    return alerts


__all__ = [
    "detect_cloud_console_login_from_new_location",
    "detect_cloud_access_key_created",
    "detect_cloud_iam_policy_attachment",
    "detect_cloud_instance_launched_from_unusual_image",
    "detect_cloud_resource_deleted",
    "detect_cloud_s3_public_bucket",
    "detect_cloud_iam_policy_change",
    "detect_cloud_resource_created_unusual",
    "detect_dns_tunneling_enhanced",
    "detect_kerberos_golden_ticket",
    "detect_s3_exfiltration_pattern",
]
