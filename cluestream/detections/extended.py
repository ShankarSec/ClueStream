"""Detections added in 2.3.0.

All detectors read the *normalized* view of an event (``event_type`` plus the ``norm`` / ``extra`` fields filled by the
parsers), so one detector covers several log sources. Every alert carries a MITRE ATT&CK mapping, a severity rationale, a
confidence value and an explanation of exactly what matched.
"""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta
from typing import Any, Dict, List, Optional

from ..mitre import ALERT_MITRE_MAP, TECHNIQUE_REGISTRY
from ._common import _Windows, _ev_to_dict, _isoformat, _make_alert, _sort_with_ts, _ts, _who

_SEV_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _mitre(tid: str, name: str, tactic: str) -> Dict[str, str]:
    base = tid.split(".")[0]
    url = f"https://attack.mitre.org/techniques/{base}/" + (f"{tid.split('.')[1]}/" if "." in tid else "")
    return {"id": tid, "name": name, "tactic": tactic, "url": url}


ALERT_MITRE_MAP.update({
    "VENDOR_DETECTION":     _mitre("T1190", "Exploit Public-Facing Application", "Initial Access"),
    "MFA_FATIGUE":          _mitre("T1621", "Multi-Factor Authentication Request Generation", "Credential Access"),
    "FIREWALL_DENY_BURST":  _mitre("T1595", "Active Scanning", "Reconnaissance"),
    "CLOUD_ADMIN_RISK":     _mitre("T1098", "Account Manipulation", "Persistence"),
    "MASS_DATA_ACCESS":     _mitre("T1530", "Data from Cloud Storage", "Collection"),
    "DB_ATTACK":            _mitre("T1190", "Exploit Public-Facing Application", "Initial Access"),
    "DB_BULK_EXTRACTION":   _mitre("T1213", "Data from Information Repositories", "Collection"),
    "MASS_SIGNUP_ABUSE":    _mitre("T1136", "Create Account", "Persistence"),
    "API_SCRAPING":         _mitre("T1119", "Automated Collection", "Collection"),
})
for _id, _n, _t in (("T1621", "Multi-Factor Authentication Request Generation", "Credential Access"),
                    ("T1119", "Automated Collection", "Collection"),
                    ("T1530", "Data from Cloud Storage", "Collection"),
                    ("T1213", "Data from Information Repositories", "Collection"),
                    ("T1136", "Create Account", "Persistence"), ("T1098", "Account Manipulation", "Persistence"),
                    ("T1562", "Impair Defenses", "Defense Evasion"), ("T1485", "Data Destruction", "Impact"),
                    ("T1531", "Account Access Removal", "Impact"), ("T1114", "Email Collection", "Collection"),
                    ("T1609", "Container Administration Command", "Execution"),
                    ("T1552", "Unsecured Credentials", "Credential Access"), ("T1071", "Application Layer Protocol", "Command and Control"),
                    ("T1048", "Exfiltration Over Alternative Protocol", "Exfiltration"), ("T1204", "User Execution", "Execution"),
                    ("T1556", "Modify Authentication Process", "Credential Access"), ("T1567", "Exfiltration Over Web Service", "Exfiltration")):
    TECHNIQUE_REGISTRY.setdefault(_id, {"name": _n, "tactic": _t, "sub": None})


def _sev_max(a: str, b: str) -> str:
    return a if _SEV_ORDER.get(a, 0) >= _SEV_ORDER.get(b, 0) else b


# ── 1. Vendor / product detections ───────────────────────────────────────────────────────────────────────────────

_KEYWORD_TECHNIQUES = [
    (r"sql\s*inj|sqli", ("T1190", "Exploit Public-Facing Application", "Initial Access")),
    (r"brute|credential stuffing|password spray|failed login", ("T1110", "Brute Force", "Credential Access")),
    (r"port\s*scan|scanning|reconnaissance|probe|nmap", ("T1046", "Network Service Discovery", "Discovery")),
    (r"command and control|c2\b|beacon|botnet|trojan|backdoor", ("T1071", "Application Layer Protocol", "Command and Control")),
    (r"exfil|data leak|dlp", ("T1048", "Exfiltration Over Alternative Protocol", "Exfiltration")),
    (r"ransom|encrypt", ("T1486", "Data Encrypted for Impact", "Impact")),
    (r"malware|virus|worm|exploit kit|payload", ("T1204", "User Execution", "Execution")),
    (r"traversal|lfi|rfi|rce|remote code|command injection|webshell|shell", ("T1190", "Exploit Public-Facing Application", "Initial Access")),
    (r"xss|cross.site", ("T1189", "Drive-by Compromise", "Initial Access")),
    (r"mfa|fraud|risky sign|impossible|anomalous (?:sign|log)|suspicious login|account takeover", ("T1078", "Valid Accounts", "Initial Access")),
    (r"spoof", ("T1557", "Adversary-in-the-Middle", "Credential Access")),
    (r"privilege|escalat|admin", ("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation")),
    (r"vulnerab|cve-", ("T1190", "Exploit Public-Facing Application", "Initial Access")),
]


def _vendor_mitre(vt: Dict) -> Dict[str, str]:
    for t in vt.get("mitre") or []:
        t = str(t)
        if re.fullmatch(r"T\d{4}(?:\.\d{3})?", t):
            reg = TECHNIQUE_REGISTRY.get(t) or TECHNIQUE_REGISTRY.get(t.split(".")[0], {})
            return _mitre(t, reg.get("name", "Reported by vendor"), reg.get("tactic", "Multiple"))
    text = f"{vt.get('name', '')} {vt.get('category', '')}".lower()
    for pat, (tid, nm, tac) in _KEYWORD_TECHNIQUES:
        if re.search(pat, text):
            return _mitre(tid, nm, tac)
    return {"id": "N/A", "name": "Vendor-reported detection (no ATT&CK technique supplied)", "tactic": "Multiple", "url": ""}


def _ids_threat(d: Dict) -> Optional[Dict]:
    """Suricata-style IDS alert events carry signature + numeric severity (1 = high) but no vendor_threat block."""
    if d.get("event_type") != "ids_alert":
        return None
    ex = d.get("extra") or {}
    sig = ex.get("signature")
    if not sig:
        return None
    sev = ex.get("severity")
    try:
        sev = {1: "HIGH", 2: "MEDIUM"}.get(int(sev), "LOW")
    except (TypeError, ValueError):
        sev = "MEDIUM"
    return {"vendor": "Suricata IDS", "name": str(sig)[:200], "severity": sev, "category": str(ex.get("category", "")),
            "action": "alert", "mitre": []}


def detect_vendor_threats(events: list) -> List[Dict]:
    """VENDOR_DETECTION - a security product in the log (IDS, WAF, EDR, firewall, cloud threat service) reported a threat.

    These are relayed, not re-derived: CLUESTREAM records what the product said, with the product's own severity, so an
    analyst sees every MEDIUM-or-higher product detection in one place next to the heuristic alerts.
    """
    groups: Dict[tuple, list] = defaultdict(list)
    for ev in events:
        d = _ev_to_dict(ev)
        vt = (d.get("extra") or {}).get("vendor_threat") or _ids_threat(d)
        if not vt or _SEV_ORDER.get(vt.get("severity", "LOW"), 0) < 2:
            continue
        who = d.get("source_ip") or d.get("hostname") or d.get("username") or ""
        groups[(vt["vendor"], vt["name"], who)].append(ev)
    alerts = []
    for (vendor, name, who), evs in groups.items():
        d0 = _ev_to_dict(evs[0])
        vt = d0["extra"].get("vendor_threat") or _ids_threat(d0)
        sev = vt["severity"]
        alerts.append(_make_alert(
            alert_type="VENDOR_DETECTION",
            name=f"{vendor}: {name}"[:140],
            severity=sev,
            confidence=70 if sev in ("HIGH", "CRITICAL") else 55,
            description=f"{vendor} reported \"{name}\" ({len(evs)} event{'s' if len(evs) != 1 else ''})"
                        + (f" involving {who}" if who else ""),
            rationale=(f"The product's own detection engine rated this {sev}. Severity is taken from the vendor ({vendor}); "
                       f"CLUESTREAM did not re-evaluate the underlying traffic."),
            recommendation="Review the product console for context, confirm whether the action was blocked, and check the "
                           "affected host/account for related activity.",
            mitre_attack=_vendor_mitre(vt),
            evidence_events=evs,
            source_ip=d0.get("source_ip"), username=d0.get("username"), hostname=d0.get("hostname"),
            vendor=vendor, vendor_category=vt.get("category", ""), vendor_action=vt.get("action", ""),
        evidence_source_complete=True))
    return alerts


# ── 2. MFA fatigue / bypass ──────────────────────────────────────────────────────────────────────────────────────

def detect_mfa_fatigue(events: list, threshold: int = 3, window_minutes: int = 10) -> List[Dict]:
    """MFA_FATIGUE - repeated failed / denied second-factor prompts for one account (push bombing, MFA bypass attempts)."""
    by_user: Dict[str, list] = defaultdict(list)
    for ev in events:
        d = _ev_to_dict(ev)
        ex = d.get("extra") or {}
        failed = (d.get("event_type") == "mfa_event" and (d.get("norm") or {}).get("outcome") == "failure") or \
            (d.get("event_type") == "authentication_failure" and ex.get("mfa_required_unmet"))
        if failed and d.get("username") and _ts(ev):
            by_user[d["username"]].append(ev)
    alerts: List[Dict] = []
    window = timedelta(minutes=window_minutes)
    for user, evs in by_user.items():
        evs, times = _sort_with_ts(evs)
        w = _Windows(times, window)
        for i, j, _t0, cnt in w:
            if cnt < threshold:
                continue
            w.skip_to(j)
            win = evs[i:j]
            ips = sorted({_ev_to_dict(e).get("source_ip") for e in win if _ev_to_dict(e).get("source_ip")})
            alerts.append(_make_alert(
                alert_type="MFA_FATIGUE", name="MFA Prompt Fatigue / Bypass Attempt", severity="HIGH", confidence=75,
                description=f"{cnt} failed or denied MFA challenges for {user} within {window_minutes} minutes"
                            + (f" (from {', '.join(ips[:3])})" if ips else ""),
                rationale="Many failed second-factor prompts in a short time indicate an attacker holding valid credentials "
                          "and pushing MFA requests until the user approves, or probing for an MFA bypass.",
                recommendation="Contact the user out-of-band, reset the password, revoke sessions, and enforce number matching "
                               "or phishing-resistant MFA.",
                mitre_attack=ALERT_MITRE_MAP["MFA_FATIGUE"], evidence_events=win,
                username=user, source_ip=ips[0] if ips else None,
            evidence_source_complete=True))
    return alerts


# ── 3. Firewall deny bursts ──────────────────────────────────────────────────────────────────────────────────────

def detect_firewall_deny_burst(events: list, threshold: int = 5, window_minutes: int = 10) -> List[Dict]:
    """FIREWALL_DENY_BURST - one source repeatedly denied by a firewall / security group."""
    by_src: Dict[str, list] = defaultdict(list)
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") != "firewall_connection" or not d.get("source_ip") or not _ts(ev):
            continue
        if str((d.get("extra") or {}).get("action", "")).lower() in ("deny", "drop", "block", "reject", "blocked", "denied"):
            by_src[d["source_ip"]].append(ev)
    alerts: List[Dict] = []
    for ip, evs in by_src.items():
        evs, times = _sort_with_ts(evs)
        w = _Windows(times, timedelta(minutes=window_minutes))
        for i, j, _t0, cnt in w:
            if cnt < threshold:
                continue
            w.skip_to(j)
            win = evs[i:j]
            ports = sorted({_ev_to_dict(e).get("port") for e in win if _ev_to_dict(e).get("port")})
            alerts.append(_make_alert(
                alert_type="FIREWALL_DENY_BURST", name="Repeated Firewall Denies From One Source", severity="MEDIUM",
                confidence=65,
                description=f"{ip} was denied {cnt} times within {window_minutes} minutes"
                            + (f" (ports {', '.join(map(str, ports[:8]))})" if ports else ""),
                rationale="A single source generating many denied connections is typical of scanning, brute-force "
                          "attempts against blocked services, or a misbehaving client.",
                recommendation="Check whether the source is expected; block it upstream if hostile; review allowed rules "
                               "for the targeted ports.",
                mitre_attack=ALERT_MITRE_MAP["FIREWALL_DENY_BURST"], evidence_events=win, source_ip=ip,
            evidence_source_complete=True))
    return alerts


# ── 4. Risky administrative / cloud actions ──────────────────────────────────────────────────────────────────────

def _r(provider, action_re, name, sev, tech, tname, tactic, why, cond=None):
    return {"provider": provider, "re": re.compile(action_re, re.I), "name": name, "sev": sev,
            "mitre": _mitre(tech, tname, tactic), "why": why, "cond": cond}


def _m365_forward(d):
    p = " ".join(f"{k}={v}" for k, v in ((d.get("extra") or {}).get("params") or {}).items()).lower()
    return (not p) or bool(re.search(r"forward|redirect|deletemessage", p))


def _m365_forward_mailbox(d):
    p = " ".join(f"{k}={v}" for k, v in ((d.get("extra") or {}).get("params") or {}).items()).lower()
    return (not p) or "forward" in p


def _k8s_secret_access(d):
    u = str(d.get("username") or "")
    return not u.startswith(("system:", "kube-"))


def _config_open(d):
    ex = d.get("extra") or {}
    return bool(ex.get("open_to_world"))


RISKY_ACTIONS = [
    _r("github", r"^repo\.destroy$", "GitHub repository deleted", "HIGH", "T1485", "Data Destruction", "Impact",
       "Deleting a repository destroys source history and is a common sabotage or cover-up step."),
    _r("github", r"two_factor_authentication\.disabled|two_factor.*disable", "GitHub two-factor authentication disabled", "HIGH", "T1556",
       "Modify Authentication Process", "Credential Access", "Turning off 2FA weakens an account and often precedes takeover."),
    _r("github", r"^hook\.create$", "GitHub webhook created", "MEDIUM", "T1098", "Account Manipulation", "Persistence",
       "A new webhook can silently exfiltrate repository events or secrets."),
    _r("github", r"^org\.add_member$", "Member added to GitHub organization", "MEDIUM", "T1098", "Account Manipulation", "Persistence",
       "New organization members expand access; confirm it was approved."),
    _r("github", r"protected_branch\.destroy|branch_protection_rule\.destroy", "GitHub branch protection removed", "MEDIUM", "T1562",
       "Impair Defenses", "Defense Evasion", "Removing branch protection allows unreviewed changes to be pushed."),
    _r("slack", r"^user_deactivated$", "Slack user deactivated", "MEDIUM", "T1531", "Account Access Removal", "Impact",
       "Deactivating accounts can be sabotage; confirm with HR / IT."),
    _r("slack", r"workspace_export_started", "Slack workspace export started", "HIGH", "T1530", "Data from Cloud Storage", "Collection",
       "A full workspace export copies all message data and is a high-value exfiltration step."),
    _r("slack", r"ekm_disenrolled|ekm_.*(?:unenroll|disable)", "Slack enterprise key management disabled", "HIGH", "T1562",
       "Impair Defenses", "Defense Evasion", "Disabling EKM removes customer-controlled encryption protection."),
    _r("gworkspace", r"TURN_OFF_2_STEP_VERIFICATION|2sv.*(?:disable|turn_off)", "Google Workspace 2-step verification turned off", "HIGH",
       "T1556", "Modify Authentication Process", "Credential Access",
       "Disabling 2-step verification for a user removes a key protection against account takeover."),
    _r("jumpcloud", r"user_deleted", "JumpCloud user deleted", "MEDIUM", "T1531", "Account Access Removal", "Impact",
       "Deleting identities can lock users out or hide an attacker's account."),
    _r("m365", r"^(?:New|Set)-InboxRule$", "Mailbox rule that forwards / hides mail", "HIGH", "T1114.003",
       "Email Collection: Email Forwarding Rule", "Collection",
       "Inbox rules that forward, redirect or delete mail are a hallmark of business e-mail compromise.", _m365_forward),
    _r("m365", r"^Set-Mailbox$", "Mailbox forwarding configured", "HIGH", "T1114.003", "Email Collection: Email Forwarding Rule",
       "Collection", "Mailbox-level forwarding silently copies all mail to another address.", _m365_forward_mailbox),
    _r("m365", r"^Add member to role", "Member added to directory role", "HIGH", "T1098.003", "Account Manipulation: Additional Cloud Roles",
       "Persistence", "Privileged role assignment is a primary persistence and escalation technique."),
    _r("m365", r"^SharingInvitationCreated$", "External sharing invitation created", "MEDIUM", "T1567", "Exfiltration Over Web Service",
       "Exfiltration", "Sharing links created for outside recipients can expose documents."),
    _r("azure", r"roleAssignments/write", "Azure role assignment created", "HIGH", "T1098.003", "Account Manipulation: Additional Cloud Roles",
       "Persistence", "Granting Azure RBAC roles can give an attacker durable privileged access."),
    _r("azure", r"keyvault/vaults/accessPolicies/write", "Key Vault access policy changed", "HIGH", "T1098", "Account Manipulation", "Persistence",
       "Access-policy changes can expose secrets and keys."),
    _r("azure", r"virtualMachines/delete|diagnosticSettings/delete|policyAssignments/delete", "Azure resource or defense deleted", "MEDIUM",
       "T1485", "Data Destruction", "Impact", "Deleting VMs or diagnostic/policy settings can be destructive or evade logging."),
    _r("gcp", r"CreateServiceAccountKey", "GCP service-account key created", "HIGH", "T1098.001", "Account Manipulation: Additional Cloud Credentials",
       "Persistence", "Long-lived service-account keys are a common persistence and exfiltration path."),
    _r("gcp", r"SetIamPolicy", "GCP IAM policy changed", "HIGH", "T1098", "Account Manipulation", "Persistence",
       "IAM policy changes can grant an attacker broad permissions."),
    _r("gcp", r"CreateRole", "GCP custom role created", "MEDIUM", "T1098", "Account Manipulation", "Persistence",
       "Custom roles can be crafted to hold powerful permissions."),
    _r("gcp", r"\bDecrypt$", "GCP KMS decrypt call", "MEDIUM", "T1552", "Unsecured Credentials", "Credential Access",
       "Bulk KMS decrypt activity can indicate secret harvesting."),
    _r("gcp", r"storage\.(?:buckets|objects)\.list$", "GCP storage enumeration", "MEDIUM", "T1619", "Cloud Storage Object Discovery", "Discovery",
       "Listing buckets and objects is a typical reconnaissance step before data theft."),
    _r("k8s", r"^create:pods/exec$", "kubectl exec into a pod", "HIGH", "T1609", "Container Administration Command", "Execution",
       "Interactive exec into workloads is how attackers pivot inside a cluster."),
    _r("k8s", r"^(?:get|list):secrets$", "Kubernetes secrets read", "HIGH", "T1552.007", "Unsecured Credentials: Container API", "Credential Access",
       "Reading Secrets exposes tokens, passwords and keys.", _k8s_secret_access),
    _r("k8s", r"^create:clusterrolebindings$", "ClusterRoleBinding created", "HIGH", "T1098", "Account Manipulation", "Persistence",
       "New cluster-wide bindings can silently grant cluster-admin."),
    _r("aws-config", r"^ResourceDeleted:AWS::(?:IAM::Policy|CloudTrail::Trail|GuardDuty|Config|KMS)", "Security control or IAM policy deleted",
       "HIGH", "T1562.008", "Impair Defenses: Disable or Modify Cloud Logs", "Defense Evasion",
       "Removing CloudTrail, GuardDuty, Config or IAM policies reduces visibility or widens access."),
    _r("aws-config", r"AWS::EC2::SecurityGroup", "Security group open to the internet", "HIGH", "T1562.007",
       "Impair Defenses: Disable or Modify Cloud Firewall", "Defense Evasion",
       "An ingress rule open to 0.0.0.0/0 exposes the workload to the whole internet.", _config_open),
]


def detect_risky_admin_actions(events: list) -> List[Dict]:
    """CLOUD_ADMIN_RISK - security-relevant administrative operations in cloud / SaaS audit logs."""
    groups: Dict[tuple, list] = defaultdict(list)
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") != "cloud_audit":
            continue
        ex = d.get("extra") or {}
        prov, action = ex.get("audit_provider", ""), str(ex.get("audit_action", ""))
        for rule in RISKY_ACTIONS:
            if rule["provider"] == prov and rule["re"].search(action) and (rule["cond"] is None or rule["cond"](d)):
                groups[(rule["name"], d.get("username") or "", d.get("source_ip") or "")].append((ev, rule))
                break
    alerts = []
    for (name, user, ip), items in groups.items():
        rule = items[0][1]
        evs = [e for e, _ in items]
        d0 = _ev_to_dict(evs[0])
        who = user or ip or "an unknown actor"
        alerts.append(_make_alert(
            alert_type="CLOUD_ADMIN_RISK", name=name, severity=rule["sev"], confidence=70,
            description=f"{name}: {len(evs)} event{'s' if len(evs) != 1 else ''} by {who} "
                        f"({(d0.get('extra') or {}).get('audit_action', '')})",
            rationale=rule["why"],
            recommendation="Confirm the change was authorised (ticket / change record). If not, revert it, rotate affected "
                           "credentials and review the actor's other activity.",
            mitre_attack=rule["mitre"], evidence_events=evs, username=user or None, source_ip=ip or None,
        evidence_source_complete=True))
    return alerts


# ── 5. Bulk data access ──────────────────────────────────────────────────────────────────────────────────────────

_BULK_OPS = re.compile(r"^(?:FileDownloaded|FileSyncDownloadedFull|FileCopied|MailItemsAccessed|SearchExported)$", re.I)


def detect_mass_data_access(events: list, threshold: int = 3, window_minutes: int = 10) -> List[Dict]:
    """MASS_DATA_ACCESS - one account downloads / accesses an unusual number of files or mail items in a short time."""
    by_user: Dict[str, list] = defaultdict(list)
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") == "cloud_audit" and _BULK_OPS.match(str((d.get("extra") or {}).get("audit_action", ""))) \
                and d.get("username") and _ts(ev):
            by_user[d["username"]].append(ev)
    alerts = []
    for user, evs in by_user.items():
        evs, times = _sort_with_ts(evs)
        w = _Windows(times, timedelta(minutes=window_minutes))
        for i, j, _t0, cnt in w:
            if cnt < threshold:
                continue
            w.skip_to(j)
            win = evs[i:j]
            alerts.append(_make_alert(
                alert_type="MASS_DATA_ACCESS", name="Bulk Download / Data Access by One Account", severity="HIGH", confidence=60,
                description=f"{user} performed {cnt} download/access operations within {window_minutes} minutes",
                rationale="A burst of file downloads or mail-item accesses by a single account can indicate data theft "
                          "after an account takeover or by a departing insider.",
                recommendation="Verify the activity with the user, review the files involved and sign-in context, and revoke "
                               "sessions if suspicious.",
                mitre_attack=ALERT_MITRE_MAP["MASS_DATA_ACCESS"], evidence_events=win, username=user,
                source_ip=_ev_to_dict(win[0]).get("source_ip"),
            evidence_source_complete=True))
    return alerts


# ── 6. Database attacks ──────────────────────────────────────────────────────────────────────────────────────────

_DB_PATTERNS = [
    (re.compile(r"\bUNION\s+(?:ALL\s+)?SELECT\b", re.I), "UNION-based SQL injection"),
    (re.compile(r"\b(?:OR|AND)\s+1\s*=\s*1\b", re.I), "tautology (1=1) injection"),
    (re.compile(r"\b(?:pg_shadow|pg_authid|mysql\.user|sys\.syslogins)\b", re.I), "credential-store table access"),
    (re.compile(r"\b(?:xp_cmdshell|LOAD_FILE\s*\(|INTO\s+(?:OUT|DUMP)FILE|pg_read_file|lo_import|COPY\s+\S+\s+(?:TO|FROM)\s+PROGRAM)", re.I),
     "file / command execution primitive"),
    (re.compile(r"\b(?:SLEEP\s*\(|BENCHMARK\s*\(|WAITFOR\s+DELAY|pg_sleep\s*\()", re.I), "time-based injection primitive"),
    (re.compile(r"\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b", re.I), "destructive DROP statement"),
]
_INTERNAL = re.compile(r"^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|::1$|fe80:|f[cd][0-9a-f]{2}:)", re.I)


def detect_db_attacks(events: list, bulk_rows: int = 5000) -> List[Dict]:
    """DB_ATTACK / DB_BULK_EXTRACTION - hostile SQL statements and very large result sets in database logs."""
    alerts = []
    seen = set()
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") != "db_query":
            continue
        ex = d.get("extra") or {}
        q = str(ex.get("query", ""))
        hits = [lbl for pat, lbl in _DB_PATTERNS if pat.search(q)]
        ip = d.get("source_ip")
        if hits and not (hits == ["destructive DROP statement"] and (not ip or _INTERNAL.match(ip))):
            key = (ip, d.get("username"), tuple(hits))
            if key not in seen:
                seen.add(key)
                alerts.append(_make_alert(
                    alert_type="DB_ATTACK", name="Hostile SQL Statement in Database Log",
                    severity="CRITICAL" if "file / command execution primitive" in hits or "credential-store table access" in hits else "HIGH",
                    confidence=75,
                    description=f"{d.get('username') or 'unknown user'} from {_who(d)} ran SQL matching: {', '.join(hits)}",
                    rationale="The statement contains constructs used for SQL injection, credential theft, command execution "
                              "or destruction, which are not part of normal application queries.",
                    recommendation="Identify the client and application, block the source, review what data was returned, "
                                   "and rotate database credentials.",
                    mitre_attack=ALERT_MITRE_MAP["DB_ATTACK"], evidence_events=[ev], source_ip=ip, username=d.get("username"),
                evidence_source_complete=True))
        rows = ex.get("rows_sent")
        if isinstance(rows, int) and rows >= bulk_rows and not hits:
            alerts.append(_make_alert(
                alert_type="DB_BULK_EXTRACTION", name="Very Large Result Set Returned", severity="MEDIUM", confidence=55,
                description=f"A query returned {rows} rows to {d.get('username') or 'unknown'} ({_who(d)})",
                rationale="Unusually large result sets can indicate bulk extraction of sensitive tables.",
                recommendation="Confirm the query belongs to a known job or report; otherwise treat as data theft.",
                mitre_attack=ALERT_MITRE_MAP["DB_BULK_EXTRACTION"], evidence_events=[ev], source_ip=ip, username=d.get("username"),
            evidence_source_complete=True))
    return alerts


# ── 7. Automated API scraping and signup abuse ───────────────────────────────────────────────────────────────────

_AUTOMATION_UA = re.compile(r"python-requests|curl/|wget/|scrapy|go-http-client|libwww|okhttp|aiohttp|httpx|java/\d", re.I)


def detect_api_scraping(events: list, threshold: int = 15, window_minutes: int = 2) -> List[Dict]:
    """API_SCRAPING - one client walking an endpoint (pagination) at machine speed."""
    by_ip: Dict[tuple, list] = defaultdict(list)
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") != "http_request" or not d.get("source_ip") or not _ts(ev):
            continue
        req = str((d.get("extra") or {}).get("request", ""))
        base = req.split("?", 1)[0]
        if "?" in req and re.search(r"[?&](?:page|offset|cursor|start|limit)=", req, re.I) or "/api/" in base:
            by_ip[(d["source_ip"], base)].append(ev)
    alerts = []
    for (ip, base), evs in by_ip.items():
        evs, times = _sort_with_ts(evs)
        w = _Windows(times, timedelta(minutes=window_minutes))
        for i, j, _t0, cnt in w:
            if cnt < threshold:
                continue
            w.skip_to(j)
            win = evs[i:j]
            uas = {str(_ev_to_dict(e).get("extra", {}).get("user_agent", "")) for e in win}
            auto = any(_AUTOMATION_UA.search(u) for u in uas)
            alerts.append(_make_alert(
                alert_type="API_SCRAPING", name="Automated API Enumeration / Scraping", severity="MEDIUM" if auto else "LOW",
                confidence=70 if auto else 50,
                description=f"{ip} made {cnt} requests to {base} within {window_minutes} minutes"
                            + (" using an automation client" if auto else ""),
                rationale="Many sequential requests to one API endpoint at machine speed indicate bulk data harvesting.",
                recommendation="Apply rate limits and authentication, review what the endpoint exposes, and block the source if abusive.",
                mitre_attack=ALERT_MITRE_MAP["API_SCRAPING"], evidence_events=win, source_ip=ip,
            evidence_source_complete=True))
    return alerts


def detect_mass_signup_abuse(events: list, threshold: int = 20, window_minutes: int = 10, idle_ratio: float = 0.5) -> List[Dict]:
    """MASS_SIGNUP_ABUSE - a burst of account sign-ups, most of which never log in (fake / alias account farming)."""
    sig = [ev for ev in events if _ev_to_dict(ev).get("event_type") == "signup_event" and _ts(ev)]
    sig, times = _sort_with_ts(sig)
    alerts = []
    w = _Windows(times, timedelta(minutes=window_minutes))
    for i, j, _t0, cnt in w:
        if cnt < threshold:
            continue
        win = sig[i:j]
        idle = sum(1 for e in win if str((_ev_to_dict(e).get("extra") or {}).get("login_count", "1")) in ("0", "", "None"))
        if idle / cnt < idle_ratio:
            continue
        w.skip_to(j)
        alerts.append(_make_alert(
            alert_type="MASS_SIGNUP_ABUSE", name="Burst of Sign-ups With No Follow-up Activity", severity="MEDIUM", confidence=60,
            description=f"{cnt} accounts were created within {window_minutes} minutes; {idle} ({idle * 100 // cnt}%) never logged in",
            rationale="Accounts registered in rapid bursts that never become active are typical of bot-driven registration, "
                      "mailbox-alias farming or promotion abuse.",
            recommendation="Add CAPTCHA / e-mail verification, rate-limit registration, and review the created accounts.",
            mitre_attack=ALERT_MITRE_MAP["MASS_SIGNUP_ABUSE"], evidence_events=win,
        evidence_source_complete=True))
    return alerts


def first_ts(alert: Dict) -> Optional[str]:  # small helper kept for the report layer
    return alert.get("first_seen") or alert.get("timestamp")


# ── 8. Sensitive path probing and S3 exposure ────────────────────────────────────────────────────────────────────

_SENSITIVE_PATH = re.compile(r"/(?:admin|administrator|config|manager|wp-admin|phpmyadmin|actuator|console|\.env|\.git|backup|server-status)(?:[/?.]|$)", re.I)


def detect_sensitive_path_probe(events: list, threshold: int = 2, window_minutes: int = 10) -> List[Dict]:
    """ADMIN_PATH_PROBING - one client repeatedly refused (401/403/404) on distinct administrative or sensitive paths."""
    by_ip: Dict[str, list] = defaultdict(list)
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") not in ("http_request", "apache_request", "iis_request") or not d.get("source_ip") or not _ts(ev):
            continue
        ex = d.get("extra") or {}
        path = str(ex.get("request") or ex.get("request_path") or ex.get("url") or "").split()[1:2] or [str(ex.get("request", ""))]
        path = path[0] if path else ""
        try:
            st = int(ex.get("http_status") or ex.get("status") or 0)
        except (TypeError, ValueError):
            st = 0
        if st in (401, 403, 404) and _SENSITIVE_PATH.search(path.split("?")[0]):
            by_ip[d["source_ip"]].append((ev, path.split("?")[0]))
    alerts = []
    for ip, items in by_ip.items():
        evs, times = _sort_with_ts([e for e, _ in items])
        paths = {id(e): p for e, p in items}
        w = _Windows(times, timedelta(minutes=window_minutes), keys=[paths[id(e)] for e in evs])
        for i, j, _t0, distinct in w:
            if distinct < threshold:
                continue
            w.skip_to(j)
            win = evs[i:j]
            alerts.append(_make_alert(
                alert_type="ADMIN_PATH_PROBING", name="Probing of Administrative / Sensitive Paths", severity="MEDIUM", confidence=60,
                description=f"{ip} was refused on {distinct} distinct administrative or sensitive paths within {window_minutes} minutes",
                rationale="Repeated requests for admin consoles, config files or backup paths that are denied or missing are typical "
                          "of attackers enumerating a target before exploitation.",
                recommendation="Block or rate-limit the source, restrict admin paths to trusted networks, and check for any successful (2xx) hits.",
                mitre_attack=_mitre("T1595.003", "Active Scanning: Wordlist Scanning", "Reconnaissance"), evidence_events=win, source_ip=ip,
            evidence_source_complete=True))
    return alerts


_SENSITIVE_KEY = re.compile(r"(?:confidential|secret|private|backup|customer|employee|payroll|credential|passwd|password|\.pem$|\.key$|\.sql$|dump)", re.I)
_SCRIPT_KEY = re.compile(r"\.(?:sh|exe|ps1|bat|php|jsp|aspx|py|elf|dll)$", re.I)


def detect_s3_exposure(events: list) -> List[Dict]:
    """S3_EXPOSURE - anonymous reads of sensitive-looking objects, or scripts / executables written into a bucket."""
    alerts = []
    anon: Dict[tuple, list] = defaultdict(list)
    uploads: Dict[tuple, list] = defaultdict(list)
    for ev in events:
        d = _ev_to_dict(ev)
        ex = d.get("extra") or {}
        op = str(ex.get("operation", ""))
        if d.get("service") != "s3-access" or not op:
            continue
        key = str(ex.get("request", "")).split("?")[0]
        status = ex.get("http_status")
        if op.endswith("GET.OBJECT") and not d.get("username") and status == 200 and _SENSITIVE_KEY.search(key):
            anon[(d.get("source_ip"), ex.get("bucket"))].append(ev)
        if (op.endswith("PUT.OBJECT") or op.endswith("POST.OBJECT")) and _SCRIPT_KEY.search(key) and status == 200:
            uploads[(d.get("source_ip"), d.get("username"))].append(ev)
    for (ip, bucket), evs in anon.items():
        alerts.append(_make_alert(
            alert_type="S3_EXPOSURE", name="Anonymous Read of Sensitive S3 Objects", severity="HIGH", confidence=70,
            description=f"{ip} downloaded {len(evs)} sensitive-looking object(s) from bucket {bucket} without authentication",
            rationale="Successful unauthenticated GETs of objects named confidential/customer/backup indicate a publicly readable bucket "
                      "that is already being harvested.",
            recommendation="Block public access on the bucket, review the bucket policy/ACLs, and assess what data was retrieved.",
            mitre_attack=ALERT_MITRE_MAP["MASS_DATA_ACCESS"], evidence_events=evs, source_ip=ip,
        evidence_source_complete=True))
    for (ip, user), evs in uploads.items():
        alerts.append(_make_alert(
            alert_type="S3_EXPOSURE", name="Script or Executable Uploaded to S3 Bucket", severity="MEDIUM", confidence=60,
            description=f"{user or ip} wrote {len(evs)} script/executable object(s) into a bucket",
            rationale="Scripts and binaries written to storage can be staging for malware delivery or persistence.",
            recommendation="Inspect the uploaded object, check who owns the credentials used, and confirm the upload was expected.",
            mitre_attack=_mitre("T1105", "Ingress Tool Transfer", "Command and Control"), evidence_events=evs, source_ip=ip, username=user,
        evidence_source_complete=True))
    return alerts


# ── 9. Offensive tooling / suspicious command lines (EDR, Sysmon, auditd, ECS) ────────────────────────────────────

_CMD_RULES = [
    (re.compile(r"mimikatz|sekurlsa::|lsadump::|privilege::debug|kerberos::golden", re.I), "Credential dumping tool (Mimikatz)", "CRITICAL",
     ("T1003", "OS Credential Dumping", "Credential Access")),
    (re.compile(r"procdump(?:64)?(?:\.exe)?\s.*lsass|comsvcs\.dll.*minidump|rundll32.*comsvcs", re.I), "LSASS memory dump", "CRITICAL",
     ("T1003.001", "OS Credential Dumping: LSASS Memory", "Credential Access")),
    (re.compile(r"reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)", re.I), "Registry hive export for credential theft", "HIGH",
     ("T1003.002", "OS Credential Dumping: Security Account Manager", "Credential Access")),
    (re.compile(r"vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit.*recoveryenabled\s+no|wbadmin\s+delete", re.I),
     "Backup / shadow-copy destruction", "CRITICAL", ("T1490", "Inhibit System Recovery", "Impact")),
    (re.compile(r"certutil(?:\.exe)?\s.*-(?:urlcache|decode)|bitsadmin(?:\.exe)?\s.*/transfer", re.I), "Living-off-the-land download", "HIGH",
     ("T1105", "Ingress Tool Transfer", "Command and Control")),
    (re.compile(r"\b(?:psexec|paexec)(?:64)?(?:\.exe)?\b|wmic\s.*process\s+call\s+create", re.I), "Remote execution tool", "HIGH",
     ("T1021.002", "Remote Services: SMB/Windows Admin Shares", "Lateral Movement")),
    (re.compile(r"\b(?:rubeus|sharphound|bloodhound|lazagne|crackmapexec|cobalt\s?strike|meterpreter)\b", re.I), "Known offensive security tool", "HIGH",
     ("T1588.002", "Obtain Capabilities: Tool", "Resource Development")),
    (re.compile(r"net(?:1)?(?:\.exe)?\s+user\s+\S+\s+\S+\s+/add|net(?:1)?\s+localgroup\s+administrators\s+\S+\s+/add", re.I), "Local account created and elevated",
     "HIGH", ("T1136.001", "Create Account: Local Account", "Persistence")),
    (re.compile(r"/dev/tcp/\d|\bnc(?:at)?\s+(?:-\w*e\w*\s+)?/bin/(?:ba)?sh|bash\s+-i\s*>&|socket\.socket.*(?:/bin/sh|subprocess|pty\.spawn)", re.I),
     "Reverse shell command", "CRITICAL", ("T1059.004", "Command and Scripting Interpreter: Unix Shell", "Execution")),
    (re.compile(r"(?:curl|wget)\s[^|;]*\|\s*(?:sudo\s+)?(?:ba)?sh\b|base64\s+-d\s*\|\s*(?:ba)?sh", re.I), "Download-and-execute pipe to shell", "HIGH",
     ("T1059.004", "Command and Scripting Interpreter: Unix Shell", "Execution")),
]


def detect_suspicious_commands(events: list) -> List[Dict]:
    """SUSPICIOUS_COMMAND - well-known offensive tools and attack command lines in process-creation events."""
    groups: Dict[tuple, list] = defaultdict(list)
    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") not in ("process_creation", "sysmon"):
            continue
        ex = d.get("extra") or {}
        text = f"{ex.get('image', '')} {ex.get('command_line') or ex.get('commandline') or ''}"
        for pat, label, sev, tech in _CMD_RULES:
            if pat.search(text):
                groups[(label, d.get("hostname") or "", d.get("username") or "")].append((ev, sev, tech))
                break
    alerts = []
    for (label, host, user), items in groups.items():
        evs = [e for e, _, _ in items]
        _, sev, tech = items[0]
        alerts.append(_make_alert(
            alert_type="SUSPICIOUS_COMMAND", name=f"Suspicious Command: {label}", severity=sev, confidence=80,
            description=f"{label} executed {len(evs)} time(s)" + (f" on {host}" if host else "") + (f" by {user}" if user else ""),
            rationale="The process image or command line matches a tool or technique used almost exclusively by attackers.",
            recommendation="Isolate the host, capture memory and the process tree, and reset credentials that may have been exposed.",
            mitre_attack=_mitre(*tech), evidence_events=evs, hostname=host or None, username=user or None,
            source_ip=_ev_to_dict(evs[0]).get("source_ip"),
        evidence_source_complete=True))
    return alerts


__all__: List[Any] = [
    "detect_vendor_threats", "detect_mfa_fatigue", "detect_firewall_deny_burst", "detect_risky_admin_actions",
    "detect_mass_data_access", "detect_db_attacks", "detect_api_scraping", "detect_mass_signup_abuse", "RISKY_ACTIONS",
    "detect_sensitive_path_probe", "detect_s3_exposure", "detect_suspicious_commands",
]
_ = _isoformat  # re-exported helper kept importable for plugins
