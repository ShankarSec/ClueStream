"""Alert explanations and the unified incident timeline.

``explain_alert`` answers three analyst questions for every alert: *which events matched* (file and line), *which rule or
pattern matched*, and *why was it scored this way*. ``build_timeline`` merges the evidence of every alert, across all log
sources, into one chronological list.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List

MAX_REFS = 10
MAX_TIMELINE = 200

# What each built-in detector looks for, in one line (kept next to the thresholds in config.yaml -> detection:)
DETECTOR_PATTERNS: Dict[str, str] = {
    "AUTH_BRUTE_FORCE": "N or more failed authentications from one IP inside the time window (detection.ssh_bruteforce)",
    "AUTH_FAILURES_THEN_SUCCESS": "repeated failures from one IP followed by a success (detection.failure_then_success)",
    "MULTI_ACCOUNT_FAILURES": "one IP failing against several different accounts (detection.multi_account) - password spraying",
    "HTTP_BRUTE_FORCE": "many 401/403 responses or login-page POSTs from one IP (detection.http_bruteforce)",
    "PORT_SCAN": "one source touching many distinct destination ports in a short window (detection.port_scan)",
    "DNS_TUNNELING": "many or unusually long DNS queries to one domain (detection.dns_tunneling)",
    "FIREWALL_DENY_BURST": "N or more firewall denies from one source in the window (detection.firewall_deny_burst)",
    "MFA_FATIGUE": "N or more failed/denied MFA prompts for one account in the window (detection.mfa_fatigue)",
    "MASS_DATA_ACCESS": "N or more file downloads / mail-item accesses by one account in the window (detection.mass_data_access)",
    "API_SCRAPING": "N or more requests to one API endpoint from one client in the window (detection.api_scraping)",
    "MASS_SIGNUP_ABUSE": "N or more sign-ups in the window, mostly never logged in (detection.mass_signup)",
    "VENDOR_DETECTION": "a security product in the log reported a MEDIUM-or-higher threat",
    "CLOUD_ADMIN_RISK": "an audit-log operation listed in RISKY_ACTIONS (cluestream/detections/extended.py)",
    "DB_ATTACK": "SQL in a database log containing injection, credential-store, file/command or destructive constructs",
    "DB_BULK_EXTRACTION": "a database query returning an unusually large number of rows",
    "SUSPICIOUS_COMMAND": "a process command line matching a known offensive tool or attack technique",
    "ADMIN_PATH_PROBING": "refused requests (401/403/404) to several administrative or sensitive paths from one client",
    "S3_EXPOSURE": "anonymous reads of sensitive-looking S3 objects, or scripts/executables written to a bucket",
    "ATTACK_CHAIN": "alerts for one entity (IP, user or host) spanning three or more ATT&CK tactics",
    "ASREP_ROASTING": "Kerberos AS-REQ without pre-authentication (PreAuthType 0) or repeated 4768 requests for one account",
    "KERBEROASTING": "several Kerberos TGS requests (4769) for RC4-encrypted tickets by one account",
    "IMPOSSIBLE_TRAVEL": "successful logins for one account from different public IPs too close together in time",
    "SQL_INJECTION": "SQL injection constructs (UNION SELECT, tautologies, SLEEP, information_schema) in a web request",
    "WEBSHELL": "web-shell parameters or functions (cmd=, eval(, system() in a web request",
    "WEBSHELL_ACTIVITY": "web-shell parameters or functions (cmd=, eval(, system() in a web request",  # legacy alias
}


def _s(text: Any) -> str:
    """Trim a sentence so it can be joined with '. ' without doubled full stops."""
    return str(text or "").strip().rstrip(".").strip()


def _ref(e: Dict[str, Any]) -> Dict[str, Any]:
    return {"source_file": os.path.basename(str(e.get("source_file") or "")), "line_number": e.get("line_number"),
            "timestamp": e.get("timestamp")}


def explain_alert(a: Dict[str, Any]) -> Dict[str, Any]:
    evidence = a.get("evidence") or []
    sev, conf = a.get("severity", "LOW"), float(a.get("confidence") or 0)
    sigma, vendor = a.get("sigma"), a.get("vendor")
    # Sigma records the true number of matching events separately because the
    # stored `evidence` list is intentionally capped (10). Use it so the
    # explanation does not understate the match count.
    sigma_total = sigma.get("matched_events") if isinstance(sigma, dict) else None
    total = sigma_total if isinstance(sigma_total, int) else a.get("evidence_count", len(evidence))
    atype = a.get("alert_type", "")
    if sigma:
        kind = "sigma"
        pattern = f"Sigma rule \"{a.get('name', '')}\"" + (f" ({sigma.get('rule_id')})" if sigma.get("rule_id") else "") + \
                  f", rule file {sigma.get('rule_file', '')}"
        sev_basis = f"the rule level \"{sigma.get('level', '')}\" maps to {sev}"
        conf_basis = "the level's baseline plus 2 points for each additional matching event (maximum 90)"
    elif vendor:
        kind = "vendor"
        pattern = f"{vendor} reported: {a.get('name', '')}" + (f" [{a.get('vendor_category')}]" if a.get("vendor_category") else "")
        sev_basis = f"severity is taken from the product itself ({vendor}); CLUESTREAM did not re-score the traffic"
        conf_basis = "fixed by the vendor's severity band (70 for HIGH/CRITICAL, 55 for MEDIUM)"
    else:
        kind = "detector"
        known = DETECTOR_PATTERNS.get(atype)
        pattern = known or _s(a.get("rationale"))[:240]
        sev_basis = "the detector's severity rule for this alert type" + \
                    (f" - {_s(a.get('rationale'))[:200]}" if known and a.get("rationale") else "")
        conf_basis = "set by the detector from how much evidence matched (see docs/DETECTION_COVERAGE.md)"
    return {
        "kind": kind, "detector": atype, "pattern": _s(pattern),
        "matched_event_count": total, "matched_events": [_ref(e) for e in evidence[:MAX_REFS]],
        "why_scored": f"Severity {sev}: {_s(sev_basis)}. Confidence {conf:.0f}%: {_s(conf_basis)}.",
    }


def explanation_text(a: Dict[str, Any], max_refs: int = 5) -> str:
    x = a.get("explanation") or explain_alert(a)
    refs = ", ".join(f"{r['source_file']}:{r['line_number']}" for r in x["matched_events"][:max_refs])
    more = x["matched_event_count"] - min(len(x["matched_events"]), max_refs)
    refs = refs + (f" (+{more} more)" if more > 0 else "")
    return f"Matched {x['matched_event_count']} event(s): {refs or 'n/a'}. Pattern: {_s(x['pattern'])}. {x['why_scored']}"


def build_timeline(alerts: List[Dict[str, Any]], limit: int = MAX_TIMELINE) -> List[Dict[str, Any]]:
    """One chronological list of alert evidence from every source file."""
    rows: List[Dict[str, Any]] = []
    seen = set()
    for a in alerts:
        for e in a.get("evidence") or []:
            key = (e.get("source_file"), e.get("line_number"), a.get("alert_id"))
            if key in seen:
                continue
            seen.add(key)
            rows.append({"timestamp": e.get("timestamp"), "source_file": os.path.basename(str(e.get("source_file") or "")),
                         "line_number": e.get("line_number"), "alert_id": a.get("alert_id"), "alert_type": a.get("alert_type"),
                         "severity": a.get("severity"), "source_ip": a.get("source_ip"), "username": a.get("username"),
                         "summary": str(e.get("raw_line") or "")[:160]})
    rows.sort(key=lambda r: (r["timestamp"] is None, str(r["timestamp"] or ""), str(r["source_file"]), r["line_number"] or 0))
    return rows[:limit]
