"""Web application detections: injection, traversal, reconnaissance and login brute force."""
from __future__ import annotations

import re
from collections import defaultdict
from functools import lru_cache
from datetime import timedelta
from typing import Dict, List, Set

from ..mitre import get_mitre_mapping
from ..severity import calculate_severity
from ._common import (
    _Windows,
    _ev_to_dict,
    _isoformat,
    _make_alert,
    _sort_with_ts,
    _who,
    _ts,
)


# Event types whose raw text *is* an HTTP request or web-server message. For every other event type (firewall, CEF/LEEF,
# database, key=value, ...) the raw line is NOT a request and must never be scanned with web-attack patterns.
_RAW_IS_REQUEST = frozenset({"http_request", "apache_request", "apache_error", "nginx_error", "iis_request"})


def _get_request(d: Dict) -> str:
    extra = d.get("extra", {}) or {}
    req = extra.get("request", "") or extra.get("request_path", "") or extra.get("url", "")
    if req:
        return req
    if d.get("event_type") in _RAW_IS_REQUEST:
        return d.get("raw", "")
    return ""


_SENSITIVE_FILES = re.compile(r"/etc/(?:passwd|shadow)|win\.ini|boot\.ini", re.I)
_PATH_SPLIT = re.compile(r"[/\\]")
_TRAVERSAL_QUERY = re.compile(r"\.\.[/\\]")


_SCANNER_UA = re.compile(r"sqlmap", re.I)

# PERF: pre-compile the attack patterns once at import time.  They used to be
# plain strings passed to ``re.search(pattern, req, re.I)`` inside the per-event
# loop, which made the regex cache look up and revalidate every pattern for
# every one of hundreds of thousands of requests.  Compiling once is
# behaviourally identical (same patterns, same re.I flag, same first-match
# short-circuit) and removes millions of redundant lookups.
_SQL_PATTERNS_C = [re.compile(p, re.I) for p in (
    r"(?:UNION(?:\s|/\*.{0,40}?\*/)+(?:ALL(?:\s|/\*.{0,40}?\*/)+)?SELECT|\bOR\s+1\s*=\s*1|\bAND\s+1\s*=\s*1|DROP\s+TABLE)",
    r"(?:['\";)]|--|/\*)\s*SELECT\s.{0,200}?\sFROM\b",
    r"(?:'|\")\s*(?:OR|AND)\s*(?:'|\")?\d",
    r"(?:\bSLEEP\s*\(|WAITFOR\s+DELAY|\bBENCHMARK\s*\()",
    r"(?:\binformation_schema\b|\bsys\.tables\b|\bsysobjects\b)",
)]
_CMD_PATTERNS_C = [re.compile(p, re.I) for p in (
    r"(?:;|\||\&\&)\s*(?:ls|cat|id|whoami|wget|curl|bash|sh|python|perl|nc)\b",
    r"(?:\$\(|`)[^`]*`",
    r"(?:cmd\.exe|/bin/bash|/bin/sh)",
)]
_CMDS_RE = r"(?:whoami|cat|ls|id|wget|curl|uname|pwd|ifconfig|nc)"
_WEBSHELL_PATTERNS_C = [re.compile(p, re.I) for p in (
    r"(?:\b(?:eval|system|passthru|shell_exec)\(|\bbase64_decode\b)",
    r"(?:^|[?&;\s])(?:cmd|exec|command|shell|payload)=[^&\s]{0,100}?\b" + _CMDS_RE + r"\b",
    r"(?:^|[?&;\s])(?:c|q)=" + _CMDS_RE + r"\b",
    r"\.(?:php|asp|aspx|jsp)\?(?:[^\s#]*[&;])?(?:cmd|exec|command|shell)=",
)]
_RE_ANY = re.compile(r".", re.I)


@lru_cache(maxsize=32768)
def _classify_http_request(req_raw: str, ua: str):
    """Return (req, sql, traversal, cmd, webshell) for one HTTP request.

    Access logs contain comparatively few distinct request paths/user-agent
    combinations repeated across hundreds of thousands of lines. The regex
    classification is pure and depends only on those two values, so caching it
    removes the bulk of the work without changing a single finding: alerts are
    still built per-event with that event's own evidence and line number.
    """
    truncated = req_raw[:4096]
    decoded = _url_decode(truncated)
    req = truncated if decoded == truncated else truncated + " " + decoded
    sql_pats = _SQL_PATTERNS_C + ([_RE_ANY] if _SCANNER_UA.search(ua) else [])
    sql = any(p.search(req) for p in sql_pats)
    traversal = bool(_is_path_traversal(truncated))
    cmd = any(p.search(req) for p in _CMD_PATTERNS_C)
    webshell = any(p.search(req) for p in _WEBSHELL_PATTERNS_C)
    return req, sql, traversal, cmd, webshell


def _url_decode(text: str, rounds: int = 3) -> str:
    """Repeatedly percent-decode (handles %252e double encoding) and fold '+' to space."""
    from urllib.parse import unquote_plus
    for _ in range(rounds):
        dec = unquote_plus(text)
        if dec == text:
            break
        text = dec
    return text


def _is_path_traversal(req: str) -> bool:
    """
    True only if the request tries to ESCAPE the web root or touch a sensitive file.
    '/docs/../index.html' normalises inside the root and is NOT traversal.
    """
    decoded = _url_decode(req)
    if _SENSITIVE_FILES.search(decoded):
        return True
    path, _, query = decoded.partition("?")
    depth = 0
    for seg in _PATH_SPLIT.split(path):
        if seg == "..":
            depth -= 1
            if depth < 0:
                return True
        elif seg not in ("", "."):
            depth += 1
    # '../' inside a parameter value is a file-inclusion/traversal attempt
    return bool(_TRAVERSAL_QUERY.search(query))


def detect_apache_attacks(events: list) -> List[Dict]:
    """SQL injection, path traversal, command injection, webshell from Apache/HTTP logs.

    Pattern classification is cached per (request, user-agent) pair; alerts are
    still constructed for every matching event with that event's own evidence.
    """
    alerts = []

    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") not in (
            "http_request", "apache_request", "apache_error",
            "nginx_error", "iis_request",
        ):
            continue

        req_raw = _get_request(d)
        if not req_raw:
            continue
        ua = d.get("extra", {}).get("user_agent", "") or ""
        req, sql_hit, trav_hit, cmd_hit, webshell_hit = _classify_http_request(req_raw, ua)

        if sql_hit:
            alerts.append(_make_alert(
                alert_type="SQL_INJECTION",
                name="SQL Injection Attempt",
                severity="HIGH",
                confidence=78,
                description=f"SQL injection pattern in HTTP request from {_who(d)}",
                rationale=(
                    "HTTP request contains SQL injection indicators matching pattern. "
                    "Successful injection may lead to data exfiltration or database compromise."
                ),
                recommendation=(
                    "Block source IP. Implement parameterized queries/prepared statements. "
                    "Deploy WAF. Review database logs for successful queries."
                ),
                mitre_attack={"id": "T1190", "name": "Exploit Public-Facing Application",
                              "tactic": "Initial Access",
                              "url": "https://attack.mitre.org/techniques/T1190/"},
                evidence_events=[ev],
                source_ip=d.get("source_ip"),
                request_preview=req[:200],
                evidence_source_complete=True))

        if trav_hit:
            alerts.append(_make_alert(
                alert_type="DIRECTORY_TRAVERSAL",
                name="Directory Traversal / Path Traversal Attempt",
                severity="HIGH",
                confidence=80,
                description=f"Path traversal attempt from {_who(d)}",
                rationale=(
                    "HTTP request contains directory traversal sequences. "
                    "Successful exploitation may expose sensitive system files."
                ),
                recommendation=(
                    "Block source IP. Validate and sanitize all file path inputs. "
                    "Implement chroot/jails. Restrict web server file permissions."
                ),
                mitre_attack={"id": "T1083", "name": "File and Directory Discovery",
                              "tactic": "Discovery",
                              "url": "https://attack.mitre.org/techniques/T1083/"},
                evidence_events=[ev],
                source_ip=d.get("source_ip"),
                request_preview=req[:200],
                evidence_source_complete=True))

        if cmd_hit:
            alerts.append(_make_alert(
                alert_type="COMMAND_INJECTION",
                name="Command Injection Attempt",
                severity="CRITICAL",
                confidence=85,
                description=f"Command injection attempt detected from {_who(d)}",
                rationale=(
                    "HTTP request contains OS command injection indicators. "
                    "If successful, this allows arbitrary code execution on the web server."
                ),
                recommendation=(
                    "Block source IP immediately. Audit web server for compromise. "
                    "Sanitize all user inputs. Deploy WAF with OWASP ruleset."
                ),
                mitre_attack={"id": "T1059", "name": "Command and Scripting Interpreter",
                              "tactic": "Execution",
                              "url": "https://attack.mitre.org/techniques/T1059/"},
                evidence_events=[ev],
                source_ip=d.get("source_ip"),
                request_preview=req[:200],
                evidence_source_complete=True))

        if webshell_hit:
            alerts.append(_make_alert(
                alert_type="WEBSHELL",
                name="Webshell Activity Detected",
                severity="CRITICAL",
                confidence=82,
                description=f"Webshell interaction detected from {_who(d)}",
                rationale=(
                    "HTTP request matches webshell invocation patterns. "
                    "Webshells provide persistent backdoor access to compromised servers."
                ),
                recommendation=(
                    "Immediately isolate the web server. Scan for uploaded PHP/ASP files. "
                    "Review recently modified files. Consider full server forensics."
                ),
                mitre_attack={"id": "T1505.003", "name": "Server Software Component: Web Shell",
                              "tactic": "Persistence",
                              "url": "https://attack.mitre.org/techniques/T1505/003/"},
                evidence_events=[ev],
                source_ip=d.get("source_ip"),
                request_preview=req[:200],
                evidence_source_complete=True))

    return alerts


_MISS_STATUS = frozenset({"401", "403", "404", "405", "410", "429"})
_GOOD_CRAWLER = re.compile(r"googlebot|bingbot|duckduckbot|baiduspider|yandexbot|slurp", re.I)
# Scripted HTTP clients walking many paths are reconnaissance even when every response is 200 (API / site mapping).
_SCRIPT_CLIENT = re.compile(r"python-requests|python-urllib|aiohttp|curl/|wget/|go-http-client|libwww|scrapy|okhttp|httpclient", re.I)


def detect_web_recon(events: list, threshold: int = 10, window_minutes: int = 5) -> List[Dict]:
    """WEB_RECONNAISSANCE — Many failed (401/403/404/...) responses, or a scripted/scanner client, from one IP in a short window."""
    by_ip: Dict[str, list] = defaultdict(list)
    alerts = []
    seen: Set[str] = set()
    window = timedelta(minutes=window_minutes)

    for ev in events:
        d = _ev_to_dict(ev)
        if d.get("event_type") in (
            "http_request", "apache_request", "nginx_error", "iis_request"
        ) and d.get("source_ip") and _ts(ev):
            extra = d.get("extra", {}) or {}
            # Enumeration produces misses. Normal client traffic (200/304 assets) and well-known
            # search crawlers are not reconnaissance (scripted clients still count); a missing status is kept (non-CLF formats).
            status = extra.get("http_status")
            ua = extra.get("user_agent", "") or ""
            if _GOOD_CRAWLER.search(ua):
                continue
            if (status is not None and str(status) not in _MISS_STATUS
                    and not _SCRIPT_CLIENT.search(ua) and not _SCANNER_UA.search(ua)):
                continue
            by_ip[d["source_ip"]].append(ev)

    for ip, evs in by_ip.items():
        evs, evs_ts = _sort_with_ts(evs)
        _w = _Windows(evs_ts, window)
        for i, j, t0, _cnt in _w:
            if _cnt < threshold:
                continue
            window_evs = evs[i:j]
            if len(window_evs) >= threshold:
                key = f"{ip}:{_isoformat(t0)}"
                if key in seen:
                    continue
                seen.add(key)
                _w.skip_to(j)
                alerts.append(_make_alert(
                    alert_type="WEB_RECONNAISSANCE",
                    name="Web Directory Enumeration / Reconnaissance",
                    severity="MEDIUM",
                    confidence=65,
                    description=(
                        f"{len(window_evs)} HTTP requests from {ip} "
                        f"within {window_minutes} minutes"
                    ),
                    rationale=(
                        "High HTTP request volume from single IP suggests automated "
                        "directory/resource enumeration (e.g., dirb, gobuster, ffuf)."
                    ),
                    recommendation=(
                        "Block or rate-limit source IP. Review requested paths for sensitive "
                        "resources. Deploy WAF. Enable HTTP 404 rate-limiting."
                    ),
                    mitre_attack=get_mitre_mapping("WEB_RECONNAISSANCE"),
                    evidence_events=window_evs[:10],
                    source_ip=ip,
                    request_count=len(window_evs),
                evidence_source_complete=True, evidence_identity_events=window_evs))
                # CLUESTREAM fix (AUD-DET-09): continue with the next non-overlapping window.
                continue

    return alerts


_LOGIN_PATH = re.compile(
    r"/(?:wp-login\.php|xmlrpc\.php|login|signin|user/login|admin/login|administrator/index\.php)(?:[/?#]|$)", re.I)


def detect_http_bruteforce(events: list, threshold: int = 10, window_minutes: int = 5) -> List[Dict]:
    """HTTP_BRUTE_FORCE — Repeated authentication failures on web endpoints."""
    by_ip: Dict[str, list] = defaultdict(list)
    alerts = []
    seen: Set[str] = set()
    window = timedelta(minutes=window_minutes)

    for ev in events:
        d = _ev_to_dict(ev)
        status = d.get("extra", {}).get("http_status") or d.get("http_status")
        extra = d.get("extra", {})
        is_login_post = (str(extra.get("http_method", "")).upper() == "POST"
                         and _LOGIN_PATH.search(str(extra.get("request_path", extra.get("request", "")))))
        if (d.get("event_type") in ("http_request", "apache_request")
                and d.get("source_ip")
                and _ts(ev)
                and (status in (401, 403, "401", "403") or is_login_post)):
            by_ip[d["source_ip"]].append(ev)

    for ip, evs in by_ip.items():
        evs, evs_ts = _sort_with_ts(evs)
        _w = _Windows(evs_ts, window)
        for i, j, t0, _cnt in _w:
            if _cnt < threshold:
                continue
            w_evs = evs[i:j]
            if len(w_evs) >= threshold:
                key = f"http:{ip}:{_isoformat(t0)}"
                if key in seen:
                    continue
                seen.add(key)
                _w.skip_to(j)
                sev = calculate_severity("HTTP_BRUTE_FORCE", {"failed_attempts": len(w_evs)})
                alerts.append(_make_alert(
                    alert_type="HTTP_BRUTE_FORCE",
                    name="HTTP Brute-Force Authentication",
                    severity=sev,
                    confidence=72,
                    description=(
                        f"{len(w_evs)} HTTP 401/403 responses to {ip} within {window_minutes} minutes"
                    ),
                    rationale=(
                        "Repeated HTTP 401/403 responses from same IP suggests automated "
                        "credential brute-forcing against a web authentication endpoint."
                    ),
                    recommendation=(
                        "Implement account lockout on the web application. "
                        "Block source IP at WAF/firewall. Enable CAPTCHA. Deploy MFA."
                    ),
                    mitre_attack=get_mitre_mapping("AUTH_BRUTE_FORCE"),
                    evidence_events=w_evs[:10],
                    source_ip=ip,
                    failed_attempts=len(w_evs),
                evidence_source_complete=True, evidence_identity_events=w_evs))
                # CLUESTREAM fix (AUD-DET-09): continue with the next non-overlapping window.
                continue

    return alerts
