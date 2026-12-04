"""Structured (JSON) log support added in 2.3.0.

* ``unwrap_document`` turns the usual vendor containers (``{"Records":[...]}``, ``{"value":[...]}``, plain arrays,
  pretty-printed single documents ...) into a flat list of record dicts.
* ``map_record`` recognises the vendor from the record's keys and returns one or more *records* in the shape used by
  ``linefmt`` (event_type, timestamp, source_ip, ... extra, norm). It returns ``None`` for shapes it does not know so the
  caller can fall back to the generic JSON handling.

Nothing here raises on odd input: every accessor is defensive and every loop is bounded.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional

from .linefmt import _IP, _int, _rec, parse_any_ts, sev_label, vendor_threat

# top-level container keys that hold the record array
CONTAINER_KEYS = ("Records", "records", "value", "findings", "Findings", "items", "entries", "configurationItems")
MAX_RECORDS_PER_DOC = 2_000_000


def g(obj: Any, path: str, default=None):
    """Safe dotted-path getter: g(r, 'a.b.0.c'). Missing keys / wrong types give ``default``."""
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return default
        if cur is None:
            return default
    return cur


def _ip(v) -> Optional[str]:
    if isinstance(v, list):
        v = v[0] if v else None
    if not isinstance(v, str):
        return None
    v = v.strip()
    if v.startswith("[") and "]" in v:
        v = v[1:v.index("]")]
    elif v.count(":") == 1 and "." in v:
        v = v.split(":")[0]
    return v if re.fullmatch(_IP, v) and v not in ("-", "::") else None


def unwrap_document(doc: Any) -> List[Dict]:
    """Return the list of record dicts contained in a parsed JSON document."""
    if isinstance(doc, list):
        out: List[Dict] = []
        for x in doc[:MAX_RECORDS_PER_DOC]:
            out.extend(unwrap_document(x) if isinstance(x, (dict, list)) and _is_container(x) else ([x] if isinstance(x, dict) else []))
        return out
    if isinstance(doc, dict):
        if _is_container(doc):
            for k in CONTAINER_KEYS:
                v = doc.get(k)
                if isinstance(v, list) and v and all(isinstance(i, dict) for i in v[:5]):
                    return unwrap_document(v)
        return [doc]
    return []


def _is_container(obj: Any) -> bool:
    if isinstance(obj, list):
        return False
    if not isinstance(obj, dict):
        return False
    if any(k in obj for k in ("eventName", "eventVersion", "userPrincipalName", "protoPayload")):
        return False
    # Google Workspace / Okta style: single dict with a list of records under a known key and few scalar siblings
    for k in CONTAINER_KEYS:
        v = obj.get(k)
        if isinstance(v, list) and (not v or isinstance(v[0], dict)):
            # NSG flow containers and Google reports keep their detail inside the items, handled by map_record
            return True
    return False


# ── mapping ────────────────────────────────────────────────────────────────────────────────────────────────────

def map_record(obj: Dict, raw: str, ts_fn=None) -> Optional[List[Dict]]:
    """Recognise the vendor of ``obj`` and return a list of records, or None when the shape is unknown."""
    for matcher, fn in _MATCHERS:
        try:
            if matcher(obj):
                res = fn(obj, raw)
                if res is None:
                    continue
                return res if isinstance(res, list) else [res]
        except (AttributeError, TypeError, ValueError, KeyError, IndexError):
            return None
    return None


def _auth(ok: bool) -> str:
    return "authentication_success" if ok else "authentication_failure"


# AWS GuardDuty ----------------------------------------------------------------------------------------------------

def _m_guardduty(o, raw):
    sev = o.get("severity")
    ip = _ip(g(o, "service.action.networkConnectionAction.remoteIpDetails.ipAddressV4")
             or g(o, "service.action.awsApiCallAction.remoteIpDetails.ipAddressV4")
             or g(o, "service.action.portProbeAction.portProbeDetails.0.remoteIpDetails.ipAddressV4")
             or g(o, "service.action.dnsRequestAction.domain"))
    port = _int(g(o, "service.action.networkConnectionAction.localPortDetails.port"))
    ts = parse_any_ts(o.get("createdAt") or o.get("updatedAt"))
    rec = _rec("vendor_alert", raw, ts=ts, src=ip, port=port, service="guardduty",
               host=g(o, "resource.instanceDetails.instanceId"),
               extra={"signature": o.get("type", ""), "title": o.get("title", ""), "severity": sev, "count": g(o, "service.count")},
               norm={"cloud_provider": "aws", "cloud_account": o.get("accountId"), "cloud_region": o.get("region"),
                     "action": "finding"}, fmt="guardduty")
    try:
        sv = float(sev)
    except (TypeError, ValueError):
        sv = 0.0
    if sv >= 4:
        rec["extra"]["vendor_threat"] = vendor_threat("AWS GuardDuty", o.get("title") or o.get("type", "finding"), sv,
                                                       o.get("type", ""), "alert")
    return rec


# AWS Security Hub / Inspector / Config ---------------------------------------------------------------------------

def _m_securityhub(o, raw):
    label = g(o, "Severity.Label") or "INFORMATIONAL"
    status = g(o, "Compliance.Status") or ""
    rec = _rec("vendor_alert", raw, ts=parse_any_ts(o.get("CreatedAt") or o.get("UpdatedAt")), service="securityhub",
               extra={"signature": o.get("Title", ""), "severity": label, "compliance": status},
               norm={"cloud_provider": "aws", "cloud_account": o.get("AwsAccountId"), "action": "finding"}, fmt="aws_securityhub")
    if sev_label(label) in ("MEDIUM", "HIGH", "CRITICAL") and status.upper() != "PASSED" and \
            g(o, "RecordState", "ACTIVE") == "ACTIVE":
        rec["extra"]["vendor_threat"] = vendor_threat("AWS Security Hub", o.get("Title", "finding"), label,
                                                       ",".join(o.get("Types", [])[:1]), "alert")
    return rec


def _m_inspector(o, raw):
    sev = o.get("severity") or "LOW"
    rec = _rec("vendor_alert", raw, ts=parse_any_ts(o.get("firstObservedAt") or o.get("updatedAt")), service="inspector",
               extra={"signature": o.get("title", ""), "severity": sev, "score": o.get("inspectorScore")},
               norm={"cloud_provider": "aws", "cloud_account": o.get("awsAccountId"), "action": "finding"}, fmt="aws_inspector")
    if sev_label(sev) in ("HIGH", "CRITICAL") and str(o.get("status", "ACTIVE")).upper() == "ACTIVE":
        rec["extra"]["vendor_threat"] = vendor_threat("AWS Inspector", o.get("title", "finding"), sev,
                                                       "vulnerability", "alert")
    return rec


_CONFIG_SENSITIVE = re.compile(r"AWS::(IAM::|CloudTrail::|KMS::|GuardDuty::|Config::|EC2::SecurityGroup|S3::Bucket)")


def _m_config(o, raw):
    status = str(o.get("configurationItemStatus", ""))
    rtype = str(o.get("resourceType", ""))
    cfg = o.get("configuration") or {}
    open_world = bool(re.search(r'"?(?:cidrIp|cidrIpv6)"?\s*[:=]\s*"?(?:0\.0\.0\.0/0|::/0)', str(cfg).replace("'", '"')))
    rec = _rec("cloud_audit", raw, ts=parse_any_ts(o.get("configurationItemCaptureTime")), service="aws-config",
               extra={"audit_provider": "aws-config", "audit_action": f"{status}:{rtype}", "resource": o.get("resourceName") or o.get("resourceId"),
                      "open_to_world": open_world, "config_status": status, "resource_type": rtype},
               norm={"cloud_provider": "aws", "cloud_account": o.get("awsAccountId"), "cloud_region": o.get("awsRegion"),
                     "action": status.lower()}, fmt="aws_config")
    return rec


# Azure -------------------------------------------------------------------------------------------------------------

_MFA_CODES = {"50074", "50076", "50072", "500121", "50158", "53003"}


def _m_azure_signin(o, raw):
    code = str(g(o, "status.errorCode", 0))
    ok = code == "0"
    ua = o.get("userAgent") or ""
    et = _auth(ok)
    risk = str(o.get("riskLevelAggregated") or o.get("riskLevelDuringSignIn") or "none").lower()
    rec = _rec(et, raw, ts=parse_any_ts(o.get("createdDateTime")), src=_ip(o.get("ipAddress")),
               user=o.get("userPrincipalName"), service="azure-ad",
               extra={"error_code": code, "failure_reason": g(o, "status.failureReason", ""), "user_agent": ua,
                      "app": o.get("appDisplayName", ""), "client_app": o.get("clientAppUsed", ""),
                      "country": g(o, "location.countryOrRegion", ""), "city": g(o, "location.city", ""),
                      "risk": risk, "ca_status": o.get("conditionalAccessStatus", ""),
                      "mfa_required_unmet": code in _MFA_CODES,
                      "legacy_auth": bool(re.search(r"BAV2ROPC|BasicAuth|\bIMAP|\bPOP3|\bSMTP", ua + " " + str(o.get("clientAppUsed", "")))),
                      "service": "azure-ad"},
               norm={"user_agent": ua, "outcome": "success" if ok else "failure", "action": "login",
                     "cloud_provider": "azure"}, fmt="azure_ad_signin")
    if risk in ("high",):
        rec["extra"]["vendor_threat"] = vendor_threat("Azure AD Identity Protection", f"Risky sign-in (risk level {risk})",
                                                       "HIGH", "identity", "alert")
    return rec


def _m_azure_activity(o, raw):
    return _rec("cloud_audit", raw, ts=parse_any_ts(o.get("eventTimestamp")), src=_ip(g(o, "httpRequest.clientIpAddress")),
                user=o.get("caller"), service="azure-activity",
                extra={"audit_provider": "azure", "audit_action": o.get("operationName", ""), "status": o.get("status", ""),
                       "resource": o.get("resourceId", "")},
                norm={"cloud_provider": "azure", "cloud_account": o.get("subscriptionId"), "action": o.get("operationName")},
                fmt="azure_activity")


def _m_azure_nsg(o, raw):
    out = []
    # Hard cap on records produced by a single JSON object. Without it, one
    # small document could expand to 50 x 200 x 5000 events and exhaust memory
    # before the ingestion event budget is checked between records.
    for blk in (g(o, "properties.flows") or [])[:50]:
        rule = blk.get("rule", "")
        for fl in (blk.get("flows") or [])[:200]:
            for tup in (fl.get("flowTuples") or [])[:5000]:
                if len(out) >= 5000:
                    return out or None
                f = tup.split(",")
                if len(f) < 8:
                    continue
                deny = f[7] == "D"
                out.append(_rec("firewall_connection", tup, ts=parse_any_ts(f[0]), src=_ip(f[1]), dst=_ip(f[2]), port=_int(f[4]),
                                service="azure-nsg", extra={"action": "deny" if deny else "allow", "proto": "TCP" if f[5] == "T" else "UDP",
                                                            "rule": rule},
                                norm={"action": "deny" if deny else "allow", "src_port": _int(f[3]),
                                      "outcome": "failure" if deny else "success", "cloud_provider": "azure"}, fmt="azure_nsg"))
    return out or None


# Okta / Duo / JumpCloud ---------------------------------------------------------------------------------------------

def _m_okta(o, raw):
    et_name = str(o.get("eventType", ""))
    res = str(g(o, "outcome.result", "")).upper()
    user = g(o, "actor.alternateId")
    ip = _ip(g(o, "client.ipAddress"))
    ua = g(o, "client.userAgent.rawUserAgent", "") or ""
    ts = parse_any_ts(o.get("published"))
    extra = {"okta_event": et_name, "reason": g(o, "outcome.reason", ""), "user_agent": ua,
             "country": g(o, "client.geographicalContext.country", ""), "service": "okta"}
    common = dict(ts=ts, src=ip, user=user, service="okta", extra=extra, fmt="okta")
    if et_name.startswith("user.session.start") or et_name in ("user.authentication.sso", "user.authentication.auth"):
        return _rec(_auth(res == "SUCCESS"), raw, **common, norm={"user_agent": ua, "action": "login"})
    if "mfa" in et_name or "push" in et_name:
        return _rec("mfa_event", raw, **common, norm={"user_agent": ua, "action": "mfa", "outcome": "success" if res == "SUCCESS" else "failure"})
    if et_name == "user.account.lock":
        return _rec("account_lockout", raw, **common, norm={"action": "lock", "outcome": "failure"})
    return _rec("auth_event", raw, **common, norm={"user_agent": ua, "action": et_name,
                                                    "outcome": "success" if res == "SUCCESS" else "failure" if res == "FAILURE" else "unknown"})


def _m_duo(o, raw):
    res = str(o.get("result", "")).upper()
    reason = str(o.get("reason", ""))
    rec = _rec("mfa_event", raw, ts=parse_any_ts(o.get("timestamp")), src=_ip(g(o, "access_device.ip")), user=g(o, "user.name"),
               host=g(o, "access_device.hostname"), service="duo",
               extra={"result": res, "reason": reason, "factor": o.get("factor", ""), "app": g(o, "application.name", ""),
                      "service": "duo"},
               norm={"action": "mfa", "outcome": "success" if res == "SUCCESS" else "failure"}, fmt="duo")
    if res == "FRAUD" or reason == "user_marked_fraud":
        rec["extra"]["vendor_threat"] = vendor_threat("Duo", "User reported MFA push as fraud", "HIGH", "mfa", "fraud")
    return rec


def _m_jumpcloud(o, raw):
    ev = str(o.get("event_type", ""))
    ok = o.get("success")
    user = g(o, "initiated_by.email")
    ip = _ip(g(o, "connection.ip") or g(o, "geoip.ip"))
    ts = parse_any_ts(o.get("timestamp"))
    if "login" in ev or "auth" in ev:
        failed = ok is False or "fail" in ev
        return _rec(_auth(not failed), raw, ts=ts, src=ip, user=user, service="jumpcloud",
                    extra={"event": ev, "error_code": o.get("error_code", ""), "country": g(o, "geoip.country_code", ""),
                           "service": "jumpcloud"}, norm={"action": "login"}, fmt="jumpcloud")
    return _rec("cloud_audit", raw, ts=ts, src=ip, user=user, service="jumpcloud",
                extra={"audit_provider": "jumpcloud", "audit_action": ev, "resource": g(o, "resource.name", "")},
                norm={"action": ev}, fmt="jumpcloud")


# SaaS audit logs ------------------------------------------------------------------------------------------------------

def _m_github(o, raw):
    return _rec("cloud_audit", raw, ts=parse_any_ts(o.get("@timestamp") or o.get("created_at")), src=_ip(o.get("actor_ip")),
                user=o.get("actor"), service="github",
                extra={"audit_provider": "github", "audit_action": o.get("action", ""), "resource": o.get("repo") or o.get("team") or o.get("org", ""),
                       "org": o.get("org", "")}, norm={"action": o.get("action")}, fmt="github_audit")


def _m_slack(o, raw):
    return _rec("cloud_audit", raw, ts=parse_any_ts(o.get("date_create")), src=_ip(g(o, "context.ip_address")),
                user=g(o, "actor.user.email") or g(o, "actor.user.name"), service="slack",
                extra={"audit_provider": "slack", "audit_action": o.get("action", ""),
                       "resource": g(o, "entity.user.email", "") or g(o, "entity.channel.name", "")},
                norm={"action": o.get("action")}, fmt="slack_audit")


def _m_gcp(o, raw):
    p = o.get("protoPayload") or {}
    code = g(p, "status.code", 0)
    return _rec("cloud_audit", raw, ts=parse_any_ts(o.get("timestamp")), src=_ip(g(p, "requestMetadata.callerIp")),
                user=g(p, "authenticationInfo.principalEmail"), service="gcp-audit",
                extra={"audit_provider": "gcp", "audit_action": p.get("methodName", ""), "resource": p.get("resourceName", ""),
                       "service_name": p.get("serviceName", ""), "status": "failed" if code not in (0, None) else "ok"},
                norm={"cloud_provider": "gcp", "action": p.get("methodName"), "outcome": "failure" if code not in (0, None) else "success",
                      "user_agent": g(p, "requestMetadata.callerSuppliedUserAgent")}, fmt="gcp_audit")


def _m_k8s(o, raw):
    sub = g(o, "objectRef.subresource", "") or ""
    res = g(o, "objectRef.resource", "") or ""
    verb = o.get("verb", "")
    user = g(o, "user.username")
    ip = _ip(o.get("sourceIPs"))
    ts = parse_any_ts(o.get("requestReceivedTimestamp") or o.get("stageTimestamp"))
    code = g(o, "responseStatus.code", 0)
    return _rec("cloud_audit", raw, ts=ts, src=ip, user=user, service="k8s-audit",
                extra={"audit_provider": "k8s", "audit_action": f"{verb}:{res}" + (f"/{sub}" if sub else ""), "verb": verb, "resource_kind": res,
                       "subresource": sub, "namespace": g(o, "objectRef.namespace", ""), "request_uri": o.get("requestURI", ""),
                       "status": code, "user_agent": o.get("userAgent", ""),
                       "decision": g(o, "annotations.authorization.k8s.io/decision", "")},
                norm={"action": f"{verb} {res}" + (f"/{sub}" if sub else ""), "user_agent": o.get("userAgent"),
                      "http_url": o.get("requestURI"), "outcome": "success" if _int(code) in range(200, 300) else "failure"}, fmt="k8s_audit")


def _m_m365(o, raw):
    op = str(o.get("Operation", ""))
    params = {}
    for p in (o.get("Parameters") or [])[:40]:
        if isinstance(p, dict) and "Name" in p:
            params[str(p["Name"])] = str(p.get("Value", ""))[:200]
    ok = str(o.get("ResultStatus", "")).lower() in ("succeeded", "true", "success", "partiallysucceeded")
    ts = parse_any_ts(o.get("CreationTime"))
    ip = _ip(o.get("ClientIP"))
    user = o.get("UserId") or o.get("UserKey")
    if op in ("UserLoggedIn", "UserLoginFailed"):
        return _rec(_auth(op == "UserLoggedIn" and ok), raw, ts=ts, src=ip, user=user, service="m365",
                    extra={"operation": op, "service": "m365"}, norm={"action": "login"}, fmt="m365")
    return _rec("cloud_audit", raw, ts=ts, src=ip, user=user, service="m365",
                extra={"audit_provider": "m365", "audit_action": op, "workload": o.get("Workload", ""), "params": params,
                       "resource": str(o.get("ObjectId", ""))[:200], "result": o.get("ResultStatus", "")},
                norm={"action": op, "outcome": "success" if ok else "failure"}, fmt="m365")


def _m_gworkspace(o, raw):
    out = []
    app = g(o, "id.applicationName", "")
    ts = parse_any_ts(g(o, "id.time"))
    ip = _ip(o.get("ipAddress"))
    user = g(o, "actor.email")
    for e in (o.get("events") or [])[:50]:
        name, typ = str(e.get("name", "")), str(e.get("type", ""))
        params = {p.get("name"): p.get("value") for p in (e.get("parameters") or [])[:30] if isinstance(p, dict)}
        if name in ("login_success", "login_failure"):
            out.append(_rec(_auth(name == "login_success"), raw, ts=ts, src=ip, user=user, service="gworkspace",
                            extra={"service": "gworkspace", "login_type": params.get("login_type", "")},
                            norm={"action": "login"}, fmt="google_workspace"))
            continue
        rec = _rec("cloud_audit", raw, ts=ts, src=ip, user=user, service="gworkspace",
                   extra={"audit_provider": "gworkspace", "audit_action": name, "app": app, "event_type_gw": typ, "params": params},
                   norm={"action": name}, fmt="google_workspace")
        if typ == "account_warning" or name == "suspicious_login":
            rec["extra"]["vendor_threat"] = vendor_threat("Google Workspace", name.replace("_", " "), "HIGH", typ, "alert")
        out.append(rec)
    return out or None


# Endpoint / EDR -------------------------------------------------------------------------------------------------------

def _base_name(path: str) -> str:
    return str(path or "").replace("\\", "/").rsplit("/", 1)[-1]


def _m_crowdstrike(o, raw):
    name = str(o.get("event_simpleName", ""))
    ts = parse_any_ts(o.get("timestamp"))
    host, user = o.get("ComputerName"), o.get("UserName")
    if name in ("ProcessRollup2", "SyntheticProcessRollup2"):
        return _rec("process_creation", raw, ts=ts, user=user, host=host, src=_ip(o.get("aip")), service="crowdstrike",
                    extra={"image": o.get("ImageFileName", ""), "command_line": o.get("CommandLine", ""), "event_id": "1",
                           "sha256": o.get("SHA256HashData", ""), "md5": o.get("MD5HashData", "")},
                    norm={"process_name": _base_name(o.get("ImageFileName")), "command_line": o.get("CommandLine"), "user": user}, fmt="crowdstrike")
    if name.startswith("NetworkConnect"):
        return _rec("network_connection", raw, ts=ts, src=_ip(o.get("LocalAddressIP4")), dst=_ip(o.get("RemoteAddressIP4")),
                    port=_int(o.get("RemotePort")), user=user, host=host, service="crowdstrike",
                    extra={"image": o.get("ImageFileName", ""), "action": "connect"}, norm={"action": "connect"}, fmt="crowdstrike")
    if name in ("UserLogonFailed2", "UserLogonFailed"):
        return _rec("authentication_failure", raw, ts=ts, src=_ip(o.get("RemoteAddressIP4")), user=user, host=host,
                    service="crowdstrike", extra={"service": "crowdstrike"}, norm={"action": "logon"}, fmt="crowdstrike")
    if name == "UserLogon":
        return _rec("authentication_success", raw, ts=ts, src=_ip(o.get("RemoteAddressIP4")), user=user, host=host,
                    service="crowdstrike", extra={"service": "crowdstrike"}, norm={"action": "logon"}, fmt="crowdstrike")
    if name == "DnsRequest":
        return _rec("dns_query", raw, ts=ts, user=user, host=host, service="crowdstrike",
                    extra={"domain": o.get("DomainName", "")}, norm={"action": "dns"}, fmt="crowdstrike")
    if o.get("DetectName") or o.get("Technique") or "Detect" in name:
        rec = _rec("vendor_alert", raw, ts=ts, user=user, host=host, service="crowdstrike",
                   extra={"signature": o.get("DetectName") or o.get("Technique") or name}, fmt="crowdstrike")
        rec["extra"]["vendor_threat"] = vendor_threat("CrowdStrike Falcon", o.get("DetectName") or o.get("Technique") or name,
                                                       o.get("Severity", "HIGH"), "edr", "detect", [o.get("TechniqueId")] if o.get("TechniqueId") else [])
        return rec
    return _rec("edr_event", raw, ts=ts, user=user, host=host, service="crowdstrike", extra={"edr_event": name}, fmt="crowdstrike")


def _m_carbonblack(o, raw):
    typ = str(o.get("type", ""))
    ts = parse_any_ts(o.get("timestamp"))
    host, user = o.get("computer_name"), o.get("username")
    if typ.endswith(".process") and not typ.startswith("watchlist"):
        return _rec("process_creation", raw, ts=ts, user=user, host=host, service="carbonblack",
                    extra={"image": o.get("path", ""), "command_line": o.get("cmdline", ""), "event_id": "1",
                           "sha256": o.get("sha256", ""), "md5": o.get("md5", "")},
                    norm={"process_name": _base_name(o.get("path")), "command_line": o.get("cmdline")}, fmt="carbonblack")
    if typ.endswith(".netconn"):
        return _rec("network_connection", raw, ts=ts, dst=_ip(o.get("remote_ip") or o.get("ipv4")), port=_int(o.get("remote_port") or o.get("port")),
                    user=user, host=host, service="carbonblack", extra={"image": o.get("path", ""), "action": "connect"}, fmt="carbonblack")
    if typ.startswith("watchlist.hit") or typ.endswith(".alert"):
        rec = _rec("vendor_alert", raw, ts=ts, user=user, host=host, service="carbonblack",
                   extra={"signature": o.get("watchlist_name") or o.get("alert_type") or typ}, fmt="carbonblack")
        rec["extra"]["vendor_threat"] = vendor_threat("VMware Carbon Black", o.get("watchlist_name") or o.get("report_name") or o.get("alert_type") or typ,
                                                       o.get("severity", 8), "edr", "alert")
        return rec
    return _rec("edr_event", raw, ts=ts, user=user, host=host, service="carbonblack", extra={"edr_event": typ}, fmt="carbonblack")


def _m_mdatp(o, raw):
    if o.get("AlertId") or o.get("Title") and o.get("Severity"):
        sev = o.get("Severity", "Low")
        rec = _rec("vendor_alert", raw, ts=parse_any_ts(o.get("AlertCreationTime") or o.get("FirstEventTime")), src=_ip(o.get("RelatedIp")),
                   host=o.get("ComputerDnsName"), user=g(o, "LoggedOnUsers.0.UserName"), service="mdatp",
                   extra={"signature": o.get("Title", ""), "severity": sev, "category": o.get("Category", "")},
                   norm={"action": "alert"}, fmt="mdatp")
        if sev_label(sev) in ("MEDIUM", "HIGH", "CRITICAL"):
            m = o.get("MitreTechniques") or []
            rec["extra"]["vendor_threat"] = vendor_threat("Microsoft Defender for Endpoint", o.get("Title", "alert"), sev,
                                                           o.get("Category", ""), "alert", m if isinstance(m, list) else [])
        return rec
    act = str(o.get("ActionType", ""))
    ts = parse_any_ts(o.get("Timestamp"))
    if act == "ProcessCreated":
        return _rec("process_creation", raw, ts=ts, user=o.get("AccountName"), host=o.get("DeviceName"), service="mdatp",
                    extra={"image": o.get("FolderPath", ""), "command_line": o.get("ProcessCommandLine", ""), "event_id": "1"},
                    norm={"process_name": o.get("FileName"), "command_line": o.get("ProcessCommandLine")}, fmt="mdatp")
    if act.startswith("NetworkConnection") or "Inbound" in act:
        rec = _rec("network_connection", raw, ts=ts, src=_ip(o.get("LocalIP")), dst=_ip(o.get("RemoteIP")), port=_int(o.get("RemotePort")),
                   host=o.get("DeviceName"), service="mdatp", extra={"action": act}, fmt="mdatp")
        if "Blocked" in act:
            rec["event_type"] = "firewall_connection"
            rec["extra"]["action"] = "deny"
        return rec
    rec = _rec("edr_event", raw, ts=ts, host=o.get("DeviceName"), user=o.get("AccountName"), service="mdatp",
               extra={"edr_event": act, "file": o.get("FileName", "")}, fmt="mdatp")
    if act == "AntivirusDetection" or "Detection" in act:
        rec["extra"]["vendor_threat"] = vendor_threat("Microsoft Defender Antivirus", o.get("ThreatName") or o.get("FileName") or act,
                                                       "HIGH", "malware", act)
    return rec


def _m_sentinelone(o, raw):
    ti = o.get("threatInfo") or {}
    name = str(ti.get("threatName", ""))
    conf = str(ti.get("confidenceLevel", "")).lower()
    cls = str(ti.get("classification", ""))
    rec = _rec("vendor_alert", raw, ts=parse_any_ts(o.get("createdAt") or ti.get("createdAt")), src=_ip(g(o, "agentDetectionInfo.agentIpV4")),
               host=g(o, "agentDetectionInfo.agentComputerName"), service="sentinelone",
               extra={"signature": name, "category": cls, "confidence": conf, "status": ti.get("mitigationStatus", "")},
               norm={"action": "threat"}, fmt="sentinelone")
    if "eicar" not in name.lower() and conf == "malicious" and cls.upper() not in ("PUP", "PUA", "ADWARE"):
        rec["extra"]["vendor_threat"] = vendor_threat("SentinelOne", name, "CRITICAL" if cls in ("Ransomware",) else "HIGH", cls,
                                                       str(ti.get("mitigationStatus", "")))
    return rec


# Network / web / WAF / ECS / Wazuh -------------------------------------------------------------------------------------

def _hdr(headers, name: str) -> str:
    for h in headers or []:
        if isinstance(h, dict) and str(h.get("name", "")).lower() == name:
            return str(h.get("value", ""))
    return ""


def _m_aws_waf(o, raw):
    r = o.get("httpRequest") or {}
    uri = r.get("uri", "")
    args = r.get("args", "")
    url = uri + (("?" + args) if args else "")
    ua = _hdr(r.get("headers"), "user-agent")
    action = str(o.get("action", "")).upper()
    rec = _rec("http_request", raw, ts=parse_any_ts(o.get("timestamp")), src=_ip(r.get("clientIp")), service="aws-waf",
               extra={"request": url, "http_method": r.get("httpMethod", ""), "user_agent": ua, "action": action.lower(),
                      "waf_rule": o.get("terminatingRuleId", "")},
               norm={"http_method": r.get("httpMethod"), "http_url": url, "user_agent": ua, "action": action.lower(), "cloud_provider": "aws"},
               fmt="aws_waf")
    rid = str(o.get("terminatingRuleId", ""))
    if action == "BLOCK" and rid not in ("Default_Action", ""):
        rec["extra"]["vendor_threat"] = vendor_threat("AWS WAF", rid.replace("AWS-AWSManagedRules", "").replace("RuleSet", " rule set") or "WAF block",
                                                       "MEDIUM", "waf", "block")
    return rec


def _m_cloudflare(o, raw):
    q = o.get("ClientRequestQuery") or ""
    url = str(o.get("ClientRequestPath", "")) + (("?" + q) if q else "")
    ua = o.get("ClientRequestUserAgent", "")
    action = str(o.get("Action", "")).lower()
    rec = _rec("http_request", raw, ts=parse_any_ts(o.get("datetime") or o.get("EdgeStartTimestamp")), src=_ip(o.get("ClientIP")),
               service="cloudflare", extra={"request": url, "http_method": o.get("ClientRequestMethod", ""), "user_agent": ua,
                                            "http_status": o.get("EdgeResponseStatus"), "action": action, "waf_rule": o.get("RuleID", "")},
               norm={"http_method": o.get("ClientRequestMethod"), "http_url": url, "user_agent": ua, "http_status": o.get("EdgeResponseStatus"),
                     "action": action}, fmt="cloudflare")
    if action in ("block", "challenge", "managed_challenge", "jschallenge") and (o.get("RuleMessage") or o.get("Source")):
        rec["extra"]["vendor_threat"] = vendor_threat("Cloudflare WAF", o.get("RuleMessage") or "WAF action", "MEDIUM", str(o.get("Source", "waf")), action)
    return rec


def _m_traefik(o, raw):
    ua = o.get("request_User-Agent") or o.get("request_user_agent") or ""
    url = o.get("RequestPath", "")
    return _rec("http_request", raw, ts=parse_any_ts(o.get("StartUTC") or o.get("time")), src=_ip(o.get("ClientAddr") or o.get("ClientHost")),
                service="traefik", extra={"request": url, "http_method": o.get("RequestMethod", ""), "user_agent": ua,
                                          "http_status": o.get("DownstreamStatus")},
                norm={"http_method": o.get("RequestMethod"), "http_url": url, "user_agent": ua, "http_status": o.get("DownstreamStatus")},
                fmt="traefik")


def _m_wazuh(o, raw):
    lvl = _int(g(o, "rule.level")) or 0
    ip = _ip(g(o, "data.srcip"))
    desc = g(o, "rule.description", "")
    rec = _rec("vendor_alert", raw, ts=parse_any_ts(o.get("timestamp")), src=ip or _ip(g(o, "agent.ip")), user=g(o, "data.srcuser") or g(o, "data.dstuser"),
               host=g(o, "agent.name"), service="wazuh",
               extra={"signature": desc, "severity": lvl, "rule_id": g(o, "rule.id", ""), "groups": g(o, "rule.groups", [])},
               norm={"action": "alert"}, fmt="wazuh")
    if lvl >= 7:
        m = g(o, "rule.mitre.id", [])
        rec["extra"]["vendor_threat"] = vendor_threat("Wazuh", desc, "CRITICAL" if lvl >= 12 else "HIGH" if lvl >= 9 else "MEDIUM",
                                                       ",".join(g(o, "rule.groups", [])[:2]) if isinstance(g(o, "rule.groups", []), list) else "",
                                                       "alert", m if isinstance(m, list) else [])
    return rec


def _m_ecs(o, raw):
    ev = o.get("event") or {}
    cat = ev.get("category")
    cat = cat[0] if isinstance(cat, list) and cat else cat
    outcome = str(ev.get("outcome", "")).lower()
    action = str(ev.get("action", ""))
    ts = parse_any_ts(o.get("@timestamp"))
    src, dst = _ip(g(o, "source.ip")), _ip(g(o, "destination.ip"))
    user = g(o, "user.name")
    host = g(o, "host.hostname") or g(o, "host.name")
    http = o.get("http") or {}
    url = g(http, "request.url") or g(o, "url.original") or g(o, "url.path") or ""
    common = dict(ts=ts, src=src, dst=dst, user=user, host=host, service="ecs", fmt="ecs")
    if cat == "authentication":
        return _rec(_auth(outcome == "success"), raw, **common, extra={"service": "ecs", "action": action}, norm={"action": action})
    if cat == "process" or o.get("process"):
        return _rec("process_creation", raw, **common, extra={"image": g(o, "process.executable", "") or g(o, "process.name", ""),
                                                              "command_line": g(o, "process.command_line", ""), "event_id": "1"},
                    norm={"process_name": g(o, "process.name"), "command_line": g(o, "process.command_line")})
    if url or cat == "web":
        return _rec("http_request", raw, **common, extra={"request": url, "http_method": g(http, "request.method", ""),
                                                          "http_status": g(http, "response.status_code"), "user_agent": g(o, "user_agent.original", "")},
                    norm={"http_url": url, "http_method": g(http, "request.method")})
    if cat == "network" or src:
        deny = outcome == "failure" or "denied" in action or "block" in action
        return _rec("firewall_connection", raw, **common, port=_int(g(o, "destination.port")),
                    extra={"action": "deny" if deny else "allow", "proto": g(o, "network.protocol", "")},
                    norm={"action": "deny" if deny else "allow", "src_port": _int(g(o, "source.port")),
                          "outcome": "failure" if deny else "success"})
    return _rec("json_event", raw, **common, extra={"ecs_action": action})


# Matchers in priority order -------------------------------------------------------------------------------------------------------

def _has(*keys):
    return lambda o: all(k in o for k in keys)


_MATCHERS = [
    (lambda o: "accountId" in o and "arn" in o and "severity" in o and "type" in o and "service" in o, _m_guardduty),
    (lambda o: "SchemaVersion" in o and "ProductArn" in o, _m_securityhub),
    (lambda o: "inspectorScore" in o or ("findingArn" in o and "awsAccountId" in o), _m_inspector),
    (lambda o: "configurationItemStatus" in o, _m_config),
    (lambda o: "userPrincipalName" in o and "ipAddress" in o and "createdDateTime" in o, _m_azure_signin),
    (lambda o: "operationName" in o and "caller" in o and "eventTimestamp" in o, _m_azure_activity),
    (lambda o: isinstance(o.get("properties"), dict) and "flows" in o["properties"], _m_azure_nsg),
    (lambda o: "eventType" in o and "outcome" in o and "actor" in o and "published" in o, _m_okta),
    (lambda o: "access_device" in o and "result" in o, _m_duo),
    (lambda o: "initiated_by" in o and "service" in o, _m_jumpcloud),
    (lambda o: "action" in o and "actor" in o and ("actor_ip" in o or "org" in o), _m_github),
    (lambda o: "date_create" in o and "action" in o and "actor" in o, _m_slack),
    (lambda o: "protoPayload" in o, _m_gcp),
    (lambda o: o.get("kind") == "Event" and "auditID" in o, _m_k8s),
    (lambda o: "Operation" in o and "Workload" in o, _m_m365),
    (lambda o: str(o.get("kind", "")).startswith("admin#reports") and "events" in o, _m_gworkspace),
    (lambda o: "event_simpleName" in o, _m_crowdstrike),
    (lambda o: str(o.get("type", "")).startswith(("ingress.event", "watchlist.hit", "feed.")), _m_carbonblack),
    (lambda o: "threatInfo" in o, _m_sentinelone),
    (lambda o: "AlertId" in o or "ActionType" in o and "DeviceName" in o, _m_mdatp),
    (lambda o: "webaclId" in o, _m_aws_waf),
    (lambda o: "ClientIP" in o and "ClientRequestPath" in o, _m_cloudflare),
    (lambda o: "RouterName" in o or ("ClientAddr" in o and "RequestPath" in o), _m_traefik),
    (lambda o: isinstance(o.get("rule"), dict) and "level" in o["rule"] and "agent" in o, _m_wazuh),
    (lambda o: "@timestamp" in o and isinstance(o.get("event"), dict) and ("source" in o or "process" in o or "url" in o), _m_ecs),
]


def known_vendors() -> Iterable[str]:
    return [fn.__name__[3:] for _, fn in _MATCHERS]
