"""Common event schema (ECS / OCSF inspired).

Every parser keeps filling the historical ParsedEvent fields (so existing detectors and reports are unchanged) and,
in addition, a ``norm`` dictionary that uses the field names below regardless of the log source. Detectors and Sigma
rules may read ``norm`` so that one rule works across, say, auth.log, Okta, Azure AD, Duo and Windows.

Field                 Meaning
--------------------  --------------------------------------------------------------------------------------------
timestamp             ISO-8601 UTC string
user                  account the event is about (login name, UPN, e-mail, caller)
src_ip / dst_ip       source / destination address (IP literals only)
src_port / dst_port   integers
action                what happened, vendor-neutral where possible (login, allow, deny, create, delete, exec, ...)
outcome               success | failure | unknown
event_category        authentication | network | web | process | cloud | iam | database | email | file | threat |
                      dns | audit | system | other
event_type            CLUESTREAM canonical type (authentication_failure, process_creation, http_request, ...)
process_name / command_line / parent_process
http_method / http_url / http_status / user_agent
host                  machine or device name
cloud_provider / cloud_account / cloud_region
raw_format            which parser produced the event (cloudtrail, okta, azure_ad_signin, cef, ...)
"""
from __future__ import annotations

from typing import Any, Dict

NORM_FIELDS = (
    "timestamp", "original_timestamp", "timezone", "event_id", "event_category",
    "event_type", "action", "outcome", "severity",
    "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
    "user", "host", "process_name", "process_id", "parent_process", "command_line",
    "file_path", "file_hash", "domain", "url", "http_method", "http_url", "http_status", "user_agent",
    "dns_query", "dns_response", "cloud_provider", "cloud_account", "cloud_region", "cloud_resource",
    "container_id", "vendor", "product",
    "source_file", "source_record_number", "parser", "parser_version", "raw_format",
)

# PERF: built once, not on every event (large corpora finalise hundreds of
# thousands of events). Keeping this immutable also prevents accidental drift
# between events in one run.
_ALIAS_GROUPS = {
    "src_port": ("src_port", "source_port", "sport"),
    "protocol": ("protocol", "proto"),
    "process_id": ("process_id", "pid", "ProcessId"),
    "file_path": ("file_path", "path", "target_path", "file"),
    "file_hash": ("file_hash", "hash", "sha256", "md5", "sha1"),
    "domain": ("domain", "dst_domain", "query_name"),
    "url": ("url", "request", "http_url"),
    "dns_query": ("dns_query", "query", "question"),
    "dns_response": ("dns_response", "answer", "response"),
    "cloud_resource": ("cloud_resource", "resource"),
    "container_id": ("container_id", "container"),
    "vendor": ("vendor", "Vendor"),
    "product": ("product", "Product"),
    "parser_version": ("parser_version",),
    "original_timestamp": ("original_timestamp", "raw_timestamp", "event_time"),
    "timezone": ("timezone", "tz"),
}

_CATEGORY_BY_TYPE = {
    "authentication_failure": ("authentication", "failure"),
    "authentication_success": ("authentication", "success"),
    "auth_event": ("authentication", "unknown"),
    "account_lockout": ("authentication", "failure"),
    "account_created": ("iam", "success"),
    "account_deleted": ("iam", "success"),
    "process_creation": ("process", "unknown"),
    "network_connection": ("network", "unknown"),
    "firewall_connection": ("network", "unknown"),
    "dns_query": ("dns", "unknown"),
    "dns_event": ("dns", "unknown"),
    "http_request": ("web", "unknown"),
    "apache_request": ("web", "unknown"),
    "iis_request": ("web", "unknown"),
    "apache_error": ("web", "unknown"),
    "nginx_error": ("web", "unknown"),
    "ids_alert": ("threat", "unknown"),
    "vendor_alert": ("threat", "unknown"),
    "db_query": ("database", "unknown"),
    "db_auth_failure": ("database", "failure"),
    "file_created": ("file", "unknown"),
    "file_delete": ("file", "unknown"),
    "registry_event": ("system", "unknown"),
    "image_load": ("process", "unknown"),
    "create_remote_thread": ("process", "unknown"),
    "process_access": ("process", "unknown"),
}


def finalize_norm(ev) -> Dict[str, Any]:
    """Fill every normalized field the parser did not set from the event's standard fields, in place.

    ``ev`` is a ParsedEvent. Returns ev.norm for convenience.
    """
    n = ev.norm
    et = ev.event_type
    cat, outcome = _CATEGORY_BY_TYPE.get(et, (None, None))
    if cat is None:
        if et.startswith("cloud_"):
            cat, outcome = "cloud", "unknown"
        elif et.startswith("sysmon_event"):
            cat, outcome = "process", "unknown"
        else:
            cat, outcome = "other", "unknown"
    n.setdefault("event_category", cat)
    n.setdefault("outcome", outcome)
    n["event_type"] = et
    if ev.timestamp is not None and "timestamp" not in n:
        n["timestamp"] = ev.timestamp.isoformat()
    # AUD-TIME-03: every event carries an explicit timestamp state. Missing or
    # invalid timestamps are "unknown", never a fabricated historical date.
    n.setdefault("original_timestamp", ev.extra.get("raw_timestamp") or
                 ev.extra.get("original_timestamp") or n.get("timestamp"))
    if ev.timestamp is None:
        n.setdefault("timestamp_status", "unknown")
        n.setdefault("timestamp_precision", "none")
    else:
        n.setdefault("timestamp_status", "parsed")
        n.setdefault("timestamp_precision",
                     "microsecond" if ev.timestamp.microsecond else "second")
        n.setdefault("timezone", "UTC")
    for key, val in (("user", ev.username), ("src_ip", ev.source_ip), ("dst_ip", ev.dest_ip),
                     ("dst_port", ev.port), ("host", ev.hostname)):
        if val not in (None, "") and key not in n:
            n[key] = val
    x = ev.extra
    if "process_name" not in n:
        img = x.get("image") or x.get("Image")
        if img:
            n["process_name"] = str(img).replace("\\", "/").rsplit("/", 1)[-1]
    for nk, xk in (("command_line", "command_line"), ("parent_process", "parent_image"),
                   ("http_method", "http_method"), ("http_url", "request"), ("http_status", "http_status"),
                   ("user_agent", "user_agent"), ("action", "action")):
        if nk not in n and x.get(xk) not in (None, ""):
            n[nk] = x[xk]
    if "http_url" not in n and x.get("url"):
        n["http_url"] = x["url"]
    # CLUESTREAM fix (AUD-NORM-01): do not assume every cloud_* event is AWS. Several
    # sources (Kubernetes, GitHub, Slack, M365, JumpCloud, Google Workspace) emit cloud_audit
    # records. Derive the provider from the parser's own evidence, otherwise leave it unset.
    if et.startswith("cloud_") and "cloud_provider" not in n and x.get("audit_provider"):
        n["cloud_provider"] = str(x["audit_provider"]).lower()

    # v4.0.0: complete canonical coverage. All values are evidence-preserving aliases;
    # vendor-specific fields stay in `extra` and the original line stays in `raw`.
    n.setdefault("event_id", ev.event_id)
    n.setdefault("source_file", ev.source_file)
    n.setdefault("source_record_number", ev.line_number)
    n.setdefault("parser", ev.service or "unknown")
    for canonical, candidates in _ALIAS_GROUPS.items():
        if canonical in n:
            continue
        for key in candidates:
            if x.get(key) not in (None, ""):
                n[canonical] = x[key]
                break

    n.setdefault("raw_format", ev.service or "unknown")
    return n
