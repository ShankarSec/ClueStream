"""Line-oriented log format parsers added in 2.3.0.

Each ``parse_*`` function takes one line (already length-capped by the caller) and returns a *record* - a plain dict::

    {"event_type", "timestamp", "source_ip", "dest_ip", "port", "username", "hostname", "service", "extra", "norm"}

or ``None`` when the line is not in that format. They never raise on odd input and use only linear-time regular
expressions on bounded input. ``LogParser`` turns records into ``ParsedEvent`` objects.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

TsFn = Callable[[str], Optional[datetime]]   # resolves "Jan 15 09:00:01" (no year) -> datetime

_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}
_IP = r"(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:]{2,39})"


# ── helpers ─────────────────────────────────────────────────────────────────────────────────────────────────────

def _utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def parse_any_ts(val) -> Optional[datetime]:
    """Best-effort timestamp parser for the formats met in these logs. Returns an aware UTC datetime or None."""
    if val is None or val == "":
        return None
    if isinstance(val, datetime):
        return _utc(val)
    if isinstance(val, (int, float)):
        return _epoch(val)
    s = str(val).strip()
    if not s or s == "-":
        return None
    if re.fullmatch(r"\d{9,13}(?:\.\d+)?", s):
        return _epoch(float(s))
    # CLUESTREAM fix (AUD-TIME-01): a trailing alphabetic zone abbreviation cannot be
    # resolved safely with strptime("%Z") - it produces a naive datetime whose meaning
    # depends on the host's local timezone. Only the unambiguous UTC/GMT/Z tags are
    # stripped (the wall-clock time is then UTC); other abbreviations are rejected rather
    # than silently mislabelled as UTC.
    abbr = re.search(r"\s+([A-Za-z]{2,5})$", s)
    if abbr:
        if abbr.group(1).upper() in ("UTC", "GMT", "Z"):
            s = s[:abbr.start()].rstrip()
        else:
            return None
    t = s.replace("Z", "+00:00") if s.endswith("Z") else s
    t = re.sub(r"(\.\d{6})\d+", r"\1", t)                      # nanoseconds -> microseconds
    t = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", t) if re.search(r"[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?[+-]\d{4}$", t) else t
    try:
        return _utc(datetime.fromisoformat(t))
    except ValueError:
        pass
    for fmt in ("%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%b %d %Y %H:%M:%S", "%d/%b/%Y:%H:%M:%S %z",
                "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S %Z", "%Y-%m-%d-%H-%M-%S", "%Y-%m-%d"):
        try:
            return _utc(datetime.strptime(s, fmt))
        except ValueError:
            continue
    return None


def _epoch(x) -> Optional[datetime]:
    try:
        x = float(x)
        if x > 10_000_000_000:
            x /= 1000.0
        return datetime.fromtimestamp(x, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def _int(v) -> Optional[int]:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def sev_label(v) -> str:
    """Map numeric (0-10) or textual vendor severities onto LOW / MEDIUM / HIGH / CRITICAL."""
    if v is None or v == "":
        return "LOW"
    if isinstance(v, (int, float)) or re.fullmatch(r"\d+(?:\.\d+)?", str(v).strip()):
        x = float(v)
        return "LOW" if x < 4 else "MEDIUM" if x < 7 else "HIGH" if x < 9 else "CRITICAL"
    t = str(v).strip().lower()
    if t in ("critical", "emergency", "fatal", "very-high", "very high", "severe"):
        return "CRITICAL"
    if t in ("high", "error", "alert", "major"):
        return "HIGH"
    if t in ("medium", "moderate", "warning", "warn", "minor"):
        return "MEDIUM"
    return "LOW"


def _rec(event_type: str, line: str, *, ts=None, src=None, dst=None, port=None, user=None, host=None, service=None,
         extra: Optional[Dict] = None, norm: Optional[Dict] = None, fmt: str = "") -> Dict:
    n = dict(norm or {})
    if fmt:
        n["raw_format"] = fmt
    return {"event_type": event_type, "raw": line, "timestamp": ts, "source_ip": src, "dest_ip": dst, "port": port,
            "username": user, "hostname": host, "service": service or fmt, "extra": dict(extra or {}), "norm": n}


def vendor_threat(vendor: str, name: str, severity, category: str = "", action: str = "", mitre=None) -> Dict:
    return {"vendor": vendor, "name": str(name)[:200], "severity": sev_label(severity),
            "category": str(category)[:120], "action": str(action)[:40], "mitre": list(mitre or [])}


# ── CEF / LEEF ──────────────────────────────────────────────────────────────────────────────────────────────────

_CEF_KEY = re.compile(r"(?:(?<=\s)|^)([A-Za-z][A-Za-z0-9_.\[\]-]{0,63})=")


def _split_unescaped(s: str, sep: str, limit: int) -> List[str]:
    parts, cur, i = [], [], 0
    while i < len(s) and len(parts) < limit:
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            cur.append(s[i + 1])
            i += 2
            continue
        if c == sep:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    parts.append("".join(cur) + s[i:] if len(parts) >= limit else "".join(cur))
    return parts


def _cef_extension(ext: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    keys = list(_CEF_KEY.finditer(ext))
    for i, m in enumerate(keys):
        end = keys[i + 1].start() if i + 1 < len(keys) else len(ext)
        out[m.group(1)] = ext[m.end():end].strip().replace("\\=", "=").replace("\\\\", "\\")
    return out


def _numeric_sev(v: str) -> Optional[float]:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def parse_cef_leef(line: str, ts_fn: TsFn) -> Optional[Dict]:
    m = re.search(r"(?:^|\s)(CEF|LEEF):(\d(?:\.\d)?)\|", line)
    if not m:
        return None
    kind = m.group(1)
    body = line[m.end():]
    if kind == "CEF":
        parts = _split_unescaped(body, "|", 6)
        if len(parts) < 7:
            return None
        vendor, product, class_id, name, sev, ext = parts[0], parts[1], parts[3], parts[4], parts[5], parts[6]
        kv = _cef_extension(ext)
        sevn = _numeric_sev(sev)
    else:
        parts = _split_unescaped(body, "|", 4 if m.group(2).startswith("1") else 5)
        if len(parts) < 5:
            return None
        vendor, product, class_id = parts[0], parts[1], parts[3]
        delim = "\t"
        attrs = parts[-1]
        if m.group(2).startswith("2"):
            d = parts[4] if len(parts) > 5 else ""
            attrs = parts[5] if len(parts) > 5 else attrs
            if d:
                delim = chr(int(d[1:], 16)) if re.fullmatch(r"x[0-9A-Fa-f]{2}", d) else d[:1]
        kv = {}
        for item in attrs.split(delim)[:400]:
            k, sepch, v = item.partition("=")
            if sepch and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", k):
                kv[k] = v.strip()
        name, sev = class_id, kv.get("sev", "")
        sevn = _numeric_sev(sev)
    low = {k.lower(): v for k, v in kv.items()}
    src, dst = low.get("src") or low.get("sourceaddress"), low.get("dst") or low.get("destinationaddress")
    port = _int(low.get("dpt") or low.get("dstport") or low.get("dstport"))
    user = low.get("duser") or low.get("suser") or low.get("usrname") or low.get("username")
    request = low.get("request") or low.get("requesturl") or ""
    action = (low.get("act") or low.get("action") or "").lower()
    cat = low.get("cat") or ""
    ts = parse_any_ts(low.get("rt") or low.get("devtime") or low.get("end") or low.get("start") or low.get("deviceCustomDate1".lower()))
    if ts is None:
        pre = line[:m.start()].strip()
        ts = ts_fn(" ".join(pre.split()[:3])) if pre else None
    host = low.get("deviceexternalid") or low.get("dvchost") or low.get("dvc")
    ident = f"{class_id} {name}".lower()
    extra = {"vendor": vendor, "product": product, "signature": name, "category": cat, "action": action,
             "proto": low.get("proto", ""), "message": low.get("msg", "")}
    norm = {"action": action or None}
    if request:
        extra["request"] = request
        et = "http_request"
        norm.update(http_url=request, user_agent=low.get("requestclientapplication"))
    elif re.search(r"auth|signin|sign-in|login|logon", ident + " " + cat.lower()):
        et = ("authentication_failure" if re.search(r"fail|denied|reject|deny|invalid", ident + " " + action + " " + low.get("msg", "").lower())
              else "authentication_success" if re.search(r"success|accept|allow", ident + " " + action) else "auth_event")
    else:
        et = "firewall_connection"
    rec = _rec(et, line, ts=ts, src=src, dst=dst if dst and re.fullmatch(_IP, dst) else None, port=port, user=user,
               host=host, service=kind.lower(), extra=extra, norm=norm, fmt=kind.lower())
    if "dstport" in low or "dpt" in low:
        rec["norm"]["dst_port"] = port
    spt = _int(low.get("spt") or low.get("srcport"))
    if spt is not None:
        rec["norm"]["src_port"] = spt
    is_threat = name.upper() == "THREAT" or (cat and sevn is not None and sevn >= 7) or \
        (kind == "LEEF" and sevn is not None and sevn >= 7) or (kind == "LEEF" and sev.lower() in ("high", "critical"))
    if is_threat and (sevn is None or sevn >= 4 or sev.lower() in ("high", "critical")):
        rec["extra"]["vendor_threat"] = vendor_threat(f"{vendor} {product}".strip(), cat or low.get("msg") or name,
                                                      sevn if sevn is not None else sev, cat, action)
    return rec


# ── Cisco ASA ───────────────────────────────────────────────────────────────────────────────────────────────────

_ASA = re.compile(r"^(?:<\d+>)?(?P<ts>\w{3}\s+\d{1,2}\s+(?:\d{4}\s+)?\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s*:?\s*%ASA-(?P<lvl>\d)-(?P<id>\d{6}):\s*(?P<msg>.*)$")
_ASA_CONN = re.compile(rf"(?:for|from|src)\s+\S*?:?({_IP})/(\d+)\b.*?\b(?:to|dst)\s+\S*?:?({_IP})/(\d+)")
_ASA_DENY_A = re.compile(rf"denied from ({_IP})/(\d+) to ({_IP})/(\d+)")
_ASA_DENY_B = re.compile(rf"Deny (\w+) src \S+?:({_IP})(?:/(\d+))? dst \S+?:({_IP})(?:/(\d+))?")


def parse_asa(line: str, ts_fn: TsFn) -> Optional[Dict]:
    m = _ASA.match(line)
    if not m:
        return None
    mid, msg, host = m["id"], m["msg"], m["host"]
    tok = m["ts"].split()
    ts = parse_any_ts(" ".join(tok)) if len(tok) == 4 else ts_fn(" ".join(tok))
    src = dst = None
    port = None
    et, action, threat = "firewall_connection", "allow", None
    user = None
    if mid in ("302013", "302015", "302014", "302016"):
        c = _ASA_CONN.search(msg)
        if c:
            src, dst, port = c.group(1), c.group(3), _int(c.group(4))
    elif mid == "106001":
        c = _ASA_DENY_A.search(msg)
        action = "deny"
        if c:
            src, dst, port = c.group(1), c.group(3), _int(c.group(4))
    elif mid in ("106023", "106014", "106015", "106010", "106006", "106007"):
        action = "deny"
        c = _ASA_DENY_B.search(msg)
        if c:
            src, dst = c.group(2), c.group(4)
            port = _int(c.group(5))
    elif mid == "106016":
        action = "deny"
        c = re.search(rf"from \(({_IP})\) to ({_IP})", msg)
        if c:
            src, dst = c.group(1), c.group(2)
        threat = vendor_threat("Cisco ASA", "IP spoofing attempt blocked", "HIGH", "spoofing", "deny")
    elif mid == "338001" or mid.startswith("3380"):
        action = "deny"
        c = re.search(rf"from ({_IP})/(\d+) to ({_IP})/(\d+)", msg)
        if c:
            src, dst, port = c.group(1), c.group(3), _int(c.group(4))
        lvl = re.search(r"threat-level:\s*([\w-]+)", msg)
        cat = re.search(r"category:\s*([\w -]+)", msg)
        threat = vendor_threat("Cisco ASA", "Blacklisted traffic blocked" + (f" ({cat.group(1).strip()})" if cat else ""),
                               lvl.group(1) if lvl else "HIGH", cat.group(1).strip() if cat else "botnet", "deny")
    elif mid in ("430003", "430002") or mid.startswith("4300"):
        action = "deny"
        c = re.search(rf"src-ip\s*=\s*({_IP}).*?dest-ip\s*=\s*({_IP})", msg)
        if c:
            src, dst = c.group(1), c.group(2)
        threat = vendor_threat("Cisco ASA", "AMP file/malware block", "HIGH", "malware", "block")
    elif mid in ("113005", "113015", "605004", "605005", "611103", "109006", "109008"):
        et, action = "authentication_failure", "deny"
        c = re.search(r"user\s*=\s*([^,\s]+)", msg) or re.search(r"for user '([^']+)'", msg)
        user = c.group(1) if c else None
        ip = re.search(rf"(?:user IP|IP|from)\s*=?\s*({_IP})", msg)
        src = ip.group(1) if ip else None
    elif mid.startswith("4000") or mid in ("733100", "733101", "733102", "733103", "322001"):
        c = re.search(rf"from ({_IP})", msg)
        src = c.group(1) if c else None
        threat = vendor_threat("Cisco ASA", "IPS/threat-detection event: " + msg[:80], "MEDIUM", "ids", "alert")
    else:
        c = _ASA_CONN.search(msg)
        if c:
            src, dst, port = c.group(1), c.group(3), _int(c.group(4))
    if src is not None and not re.fullmatch(_IP, src):
        src = None
    if dst is not None and not re.fullmatch(_IP, dst):
        dst = None
    rec = _rec(et, line, ts=ts, src=src, dst=dst, port=port, user=user, host=host, service="cisco-asa",
               extra={"action": action, "asa_id": mid, "asa_level": int(m["lvl"]), "message": msg[:300]},
               norm={"action": action, "outcome": "failure" if action == "deny" else "success"}, fmt="cisco_asa")
    if threat:
        rec["extra"]["vendor_threat"] = threat
    return rec


# ── Palo Alto PAN-OS (CSV syslog) ───────────────────────────────────────────────────────────────────────────────

def parse_panos(line: str, ts_fn: TsFn) -> Optional[Dict]:
    if not re.match(r"^(?:<\d+>[^,]*?)?[^,]{0,32},\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2},", line):
        return None
    f = [c.strip() for c in line.split(",", 80)]
    if len(f) < 26 or f[3] not in ("TRAFFIC", "THREAT", "AUTHENTICATION", "SYSTEM", "CONFIG", "URL", "GLOBALPROTECT"):
        return None
    ts = parse_any_ts(f[6])
    typ = f[3]
    if typ == "AUTHENTICATION":
        ip = f[8] if len(f) > 8 and re.fullmatch(_IP, f[8]) else None
        user = f[9] or None
        res = " ".join(f[19:24]).lower() if len(f) > 23 else ""
        bad = re.search(r"fail|reject|denied", res)
        return _rec("authentication_failure" if bad else "authentication_success", line, ts=ts, src=ip, user=user,
                    service="panos", extra={"action": "auth-fail" if bad else "auth-ok", "panos_type": typ},
                    norm={"outcome": "failure" if bad else "success"}, fmt="panos")
    if len(f) < 31:
        return None
    src, dst = f[7], f[8]
    port, spt = _int(f[25]), _int(f[24])
    action = f[30].lower()
    rec = _rec("firewall_connection", line, ts=ts, src=src if re.fullmatch(_IP, src) else None,
               dst=dst if re.fullmatch(_IP, dst) else None, port=port, user=f[12] or None, service="panos",
               extra={"action": action, "rule": f[11], "app": f[14], "proto": f[29], "panos_type": typ},
               norm={"action": action, "src_port": spt, "outcome": "failure" if action in ("deny", "drop", "block", "reset-both") else "success"},
               fmt="panos")
    if typ == "THREAT":
        name = next((c for c in f[31:36] if c and not re.fullmatch(r"[\d.]+|any", c)), "PAN-OS threat")
        sev = next((c for c in f[32:38] if c.lower() in ("informational", "low", "medium", "high", "critical")), "HIGH")
        rec["extra"]["vendor_threat"] = vendor_threat("Palo Alto PAN-OS", name, sev, f[4], action)
    return rec


# ── Snort fast alert ────────────────────────────────────────────────────────────────────────────────────────────

_SNORT = re.compile(
    rf"^(?P<ts>\d{{2}}/\d{{2}}-\d{{2}}:\d{{2}}:\d{{2}}(?:\.\d+)?)\s+\[\*\*\]\s+\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+(?P<msg>.*?)\s+\[\*\*\]"
    rf"(?:\s+\[Classification:\s*(?P<cls>[^\]]*)\])?(?:\s+\[Priority:\s*(?P<pri>\d+)\])?\s+\{{(?P<proto>\w+)\}}\s+"
    rf"(?P<src>{_IP})(?::(?P<sp>\d+))?\s+->\s+(?P<dst>{_IP})(?::(?P<dp>\d+))?")


def parse_snort(line: str, ts_fn: TsFn) -> Optional[Dict]:
    m = _SNORT.match(line.strip())
    if not m:
        return None
    mm, rest = m["ts"].split("-", 1)
    mon, day = mm.split("/")
    mon_name = list(_MONTHS)[int(mon) - 1] if 1 <= int(mon) <= 12 else "Jan"
    ts = ts_fn(f"{mon_name} {int(day)} {rest.split('.')[0]}")
    pri = _int(m["pri"]) or 3
    sev = "HIGH" if pri == 1 else "MEDIUM" if pri == 2 else "LOW"
    rec = _rec("ids_alert", line, ts=ts, src=m["src"], dst=m["dst"], port=_int(m["dp"]), service="snort",
               extra={"signature": m["msg"], "category": m["cls"] or "", "severity": pri, "proto": m["proto"],
                      "sid": m["sid"]}, norm={"action": "alert", "src_port": _int(m["sp"])}, fmt="snort")
    if re.search(r"POLICY|INFO\b|Not Suspicious", m["msg"] + " " + (m["cls"] or ""), re.I) and pri >= 3:
        return rec
    rec["extra"]["vendor_threat"] = vendor_threat("Snort", m["msg"], sev, m["cls"] or "", "alert")
    return rec


# ── AWS VPC flow logs (space separated, header line gives field names) ───────────────────────────────────────────

_VPC_DEFAULT = ["version", "account-id", "interface-id", "srcaddr", "dstaddr", "srcport", "dstport", "protocol",
                "packets", "bytes", "start", "end", "action", "log-status"]


def is_vpc_header(line: str) -> bool:
    return line.startswith("version ") and "srcaddr" in line and "dstaddr" in line


def parse_vpc(line: str, fields: Optional[List[str]]) -> Optional[Dict]:
    cols = line.split()
    names = fields or _VPC_DEFAULT
    if len(cols) != len(names) or not cols[0].isdigit():
        return None
    r = dict(zip(names, cols))
    src, dst = r.get("srcaddr"), r.get("dstaddr")
    status = (r.get("log-status") or "OK").upper()
    if status != "OK":      # NODATA / SKIPDATA: aggregation interval without (or with skipped) flow records
        return _rec("network_connection", line, ts=parse_any_ts(r.get("start") or r.get("end")),
                    src=src if src and re.fullmatch(_IP, src) else None, dst=dst if dst and re.fullmatch(_IP, dst) else None,
                    port=_int(r.get("dstport")), service="vpc-flow", extra={"action": status.lower()},
                    norm={"action": status.lower(), "cloud_provider": "aws"}, fmt="vpc_flow")
    if not (src and dst and re.fullmatch(_IP, src) and re.fullmatch(_IP, dst)):
        return None
    action = (r.get("action") or "").lower()
    ts = parse_any_ts(r.get("start") or r.get("end"))
    return _rec("firewall_connection", line, ts=ts, src=src, dst=dst, port=_int(r.get("dstport")), service="vpc-flow",
                host=r.get("interface-id"),
                extra={"action": "deny" if action == "reject" else "allow", "proto": r.get("protocol", ""),
                       "bytes": _int(r.get("bytes")), "packets": _int(r.get("packets"))},
                norm={"action": "deny" if action == "reject" else "allow", "src_port": _int(r.get("srcport")),
                      "outcome": "failure" if action == "reject" else "success", "cloud_provider": "aws",
                      "cloud_account": r.get("account-id")}, fmt="vpc_flow")


# ── AWS S3 server access log / ALB / HAProxy / nginx-like web logs ───────────────────────────────────────────────

_S3 = re.compile(
    rf'^(?P<owner>[0-9a-f]{{32,64}})\s+(?P<bucket>\S+)\s+\[(?P<ts>[^\]]+)\]\s+(?P<ip>{_IP})\s+(?P<req>\S+)\s+\S+\s+(?P<op>\S+)\s+(?P<key>\S+)\s+'
    rf'"(?P<line>[^"]*)"\s+(?P<status>\d{{3}}|-)\s+(?P<err>\S+)\s+(?P<bytes>\S+)\s+(?P<size>\S+)\s+\S+\s+\S+\s+"[^"]*"\s+"(?P<ua>[^"]*)"')


def parse_s3_access(line: str) -> Optional[Dict]:
    m = _S3.match(line)
    if not m:
        return None
    req = m["line"].split()
    url = req[1] if len(req) > 1 else m["key"]
    user = m["req"] if m["req"] != "-" else None
    return _rec("http_request", line, ts=parse_any_ts(m["ts"]), src=m["ip"], user=user, service="s3-access",
                host=m["bucket"], extra={"request": url, "http_method": req[0] if req else "", "http_status": _int(m["status"]),
                                         "user_agent": m["ua"], "bytes": _int(m["bytes"]) or 0, "operation": m["op"],
                                         "bucket": m["bucket"]},
                norm={"http_method": req[0] if req else None, "http_url": url, "http_status": _int(m["status"]),
                      "user_agent": m["ua"], "cloud_provider": "aws", "action": m["op"].lower()}, fmt="aws_s3_access")


_ALB = re.compile(
    rf'^(?P<type>https?|h2|grpcs?|wss?)\s+(?P<ts>\d{{4}}-\d{{2}}-\d{{2}}T[\d:.]+Z)\s+(?P<elb>\S+)\s+(?P<client>{_IP}):(?P<cport>\d+)\s+(?P<target>\S+)\s+'
    rf'\S+\s+\S+\s+\S+\s+(?P<elbstatus>\d{{3}}|-)\s+(?P<tstatus>\S+)\s+\S+\s+\S+\s+"(?P<req>[^"]*)"\s+"(?P<ua>[^"]*)"')


def parse_alb(line: str) -> Optional[Dict]:
    m = _ALB.match(line)
    if not m:
        return None
    req = m["req"].split()
    url = req[1] if len(req) > 1 else ""
    return _rec("http_request", line, ts=parse_any_ts(m["ts"]), src=m["client"], service="aws-alb",
                extra={"request": url, "http_method": req[0] if req else "", "http_status": _int(m["elbstatus"]),
                       "user_agent": m["ua"]},
                norm={"http_method": req[0] if req else None, "http_url": url, "http_status": _int(m["elbstatus"]),
                      "user_agent": m["ua"], "cloud_provider": "aws"}, fmt="aws_alb")


_HAPROXY = re.compile(
    rf'^(?:(?P<ts>\w{{3}}\s+\d{{1,2}}\s+\d{{2}}:\d{{2}}:\d{{2}})\s+\S+\s+)?haproxy\[\d+\]:\s+(?P<ip>{_IP}):(?P<port>\d+)\s+\[(?P<acc>[^\]]+)\]\s+'
    rf'(?P<fe>\S+)\s+(?P<be>\S+)\s+\S+\s+(?P<status>\d{{3}})\s+(?P<bytes>\d+)\s+.*?"(?P<req>[^"]*)"\s*$')


def parse_haproxy(line: str, ts_fn: TsFn) -> Optional[Dict]:
    m = _HAPROXY.match(line)
    if not m:
        return None
    req = m["req"].split()
    url = req[1] if len(req) > 1 else ""
    ts = None
    try:
        ts = _utc(datetime.strptime(m["acc"].split(".")[0], "%d/%b/%Y:%H:%M:%S"))
    except ValueError:
        ts = ts_fn(m["ts"]) if m["ts"] else None
    return _rec("http_request", line, ts=ts, src=m["ip"], service="haproxy",
                extra={"request": url, "http_method": req[0] if req else "", "http_status": _int(m["status"]),
                       "backend": m["be"]},
                norm={"http_method": req[0] if req else None, "http_url": url, "http_status": _int(m["status"])},
                fmt="haproxy")


# ── F5 ASM, FortiGate, Juniper SRX ──────────────────────────────────────────────────────────────────────────────

def _kv_csv(text: str) -> Dict[str, str]:
    """key=value pairs separated by commas (F5 ASM); a value runs until the next ',key='."""
    out: Dict[str, str] = {}
    keys = list(re.finditer(r"(?:^|,)([A-Za-z_][A-Za-z0-9_]{0,48})=", text))
    for i, m in enumerate(keys):
        end = keys[i + 1].start() if i + 1 < len(keys) else len(text)
        out[m.group(1)] = text[m.end():end]
    return out


def parse_f5_asm(line: str, ts_fn: TsFn) -> Optional[Dict]:
    i = line.find(" ASM:")
    if i < 0:
        return None
    kv = _kv_csv(line[i + 5:].strip())
    ip = kv.get("ip_client")
    if not ip:
        return None
    ts = parse_any_ts(kv.get("date_time")) or ts_fn(" ".join(line.split()[:3]))
    status = kv.get("request_status", "")
    attack = kv.get("attack_type", "")
    uri = kv.get("uri", "")
    rec = _rec("http_request", line, ts=ts, src=ip, user=kv.get("username") or None, service="f5-asm",
               extra={"request": uri, "http_method": kv.get("method", ""), "user_agent": kv.get("user_agent", ""),
                      "action": status, "attack_type": attack},
               norm={"http_method": kv.get("method"), "http_url": uri, "user_agent": kv.get("user_agent"),
                     "action": status}, fmt="f5_asm")
    if attack and status in ("blocked", "alerted"):
        rec["extra"]["vendor_threat"] = vendor_threat("F5 ASM", attack, kv.get("severity", "HIGH"), "waf", status)
    return rec


def parse_fortigate(line: str, kv: Dict[str, str], ts_fn: TsFn) -> Optional[Dict]:
    if "devname" not in kv or "logid" not in kv:
        return None
    typ, sub = kv.get("type", ""), kv.get("subtype", "")
    ts = parse_any_ts(kv.get("eventtime")) or parse_any_ts(f"{kv.get('date', '')} {kv.get('time', '')}".strip())
    action = (kv.get("action") or "").lower()
    src = kv.get("srcip")
    rec = _rec("firewall_connection", line, ts=ts, src=src, dst=kv.get("dstip"), port=_int(kv.get("dstport")),
               user=kv.get("user") or None, host=kv.get("devname"), service="fortigate",
               extra={"action": action, "proto": kv.get("proto", ""), "fgt_type": typ, "fgt_subtype": sub,
                      "message": kv.get("msg", "")},
               norm={"action": action, "src_port": _int(kv.get("srcport")),
                     "outcome": "failure" if action in ("deny", "drop", "block", "blocked") else "success"}, fmt="fortigate")
    attack = kv.get("attack") or kv.get("virus") or ""
    if typ == "utm" and attack:
        rec["extra"]["vendor_threat"] = vendor_threat("FortiGate " + sub, attack, kv.get("severity") or kv.get("level", "HIGH"),
                                                       sub, action)
        if kv.get("url"):
            rec["extra"]["request"] = kv["url"]
            rec["event_type"] = "http_request"
    elif typ == "event" and re.search(r"brute|attack|scan|flood", kv.get("msg", ""), re.I):
        rec["extra"]["vendor_threat"] = vendor_threat("FortiGate " + sub, kv.get("msg", "event"), kv.get("level", "HIGH"), sub, action)
    return rec


_SRX = re.compile(rf"RT_FLOW:\s+(?P<ev>RT_FLOW_SESSION_\w+):\s+session \w+\s+(?P<proto>\w+)\s+(?P<s>{_IP})/(?P<sp>\d+)->(?P<d>{_IP})/(?P<dp>\d+)\s+.*?\s(?P<pol>\S+)\s+vsys\d+")


def parse_juniper_srx(line: str, ts_fn: TsFn) -> Optional[Dict]:
    m = _SRX.search(line)
    if not m:
        return None
    pre = line[:m.start()].split()
    ts = ts_fn(" ".join(pre[:3])) if len(pre) >= 3 else None
    deny = m["ev"].endswith("DENY")
    return _rec("firewall_connection", line, ts=ts, src=m["s"], dst=m["d"], port=_int(m["dp"]), service="juniper-srx",
                host=pre[3] if len(pre) > 3 else None,
                extra={"action": "deny" if deny else "allow", "proto": m["proto"], "rule": m["pol"]},
                norm={"action": "deny" if deny else "allow", "src_port": _int(m["sp"]),
                      "outcome": "failure" if deny else "success"}, fmt="juniper_srx")


# ── Zeek TSV ────────────────────────────────────────────────────────────────────────────────────────────────────

def parse_zeek(line: str, fields: List[str], path: str) -> Optional[Dict]:
    cols = line.split("\t")
    if len(cols) < len(fields) - 2 or not fields:
        return None
    r = dict(zip(fields, cols))
    ts = parse_any_ts(r.get("ts"))
    src, dst = r.get("id.orig_h"), r.get("id.resp_h")
    src = src if src and re.fullmatch(_IP, src) else None
    dst = dst if dst and re.fullmatch(_IP, dst) else None
    base = dict(ts=ts, src=src, dst=dst, port=_int(r.get("id.resp_p")), service="zeek")
    if "method" in r and "uri" in r:
        url = r["uri"]
        return _rec("http_request", line, **base, extra={"request": url, "http_method": r["method"], "http_status": _int(r.get("status_code")),
                                                          "user_agent": r.get("user_agent", ""), "host_header": r.get("host", "")},
                    norm={"http_method": r["method"], "http_url": url, "http_status": _int(r.get("status_code")),
                          "user_agent": r.get("user_agent")}, fmt="zeek_http")
    if "query" in r:
        return _rec("dns_query", line, **base, extra={"domain": r["query"], "record_type": r.get("qtype_name", "")}, fmt="zeek_dns")
    if "conn_state" in r:
        st = r["conn_state"]
        deny = st in ("REJ", "RSTO", "RSTOS0", "S0")
        return _rec("firewall_connection", line, **base, extra={"action": "deny" if deny else "allow", "proto": r.get("proto", ""),
                                                                  "conn_state": st}, norm={"outcome": "failure" if deny else "success"},
                    fmt="zeek_conn")
    return _rec("network_connection", line, **base, extra={"zeek_path": path}, fmt="zeek_" + (path or "log"))


# ── MySQL slow / general query log ──────────────────────────────────────────────────────────────────────────────

class MySQLState:
    """Accumulates the '# Time' / '# User@Host' / '# Query_time' header lines that precede a statement."""

    def __init__(self) -> None:
        self.ts: Optional[datetime] = None
        self.user = self.ip = self.host = None
        self.qtime = self.rows = None

    def feed_header(self, line: str) -> bool:
        if line.startswith("# Time:"):
            self.ts = parse_any_ts(line[7:].strip())
            return True
        if line.startswith("# User@Host:"):
            m = re.match(r"# User@Host:\s*(\S+?)\[(\S*?)\]\s*@\s*(\S*)\s*\[([^\]]*)\]", line)
            if m:
                self.user, self.host = m.group(1), m.group(3)
                ip = m.group(4)
                self.ip = ip if re.fullmatch(_IP, ip) else None
            return True
        if line.startswith("# Query_time:"):
            m = re.search(r"Query_time:\s*([\d.]+).*?Rows_sent:\s*(\d+)", line)
            if m:
                self.qtime, self.rows = float(m.group(1)), int(m.group(2))
            return True
        return line.startswith("#")

    def statement(self, line: str) -> Dict:
        return _rec("db_query", line, ts=self.ts, src=self.ip, user=self.user, host=self.host, service="mysql",
                    extra={"query": line[:2000], "rows_sent": self.rows, "query_time": self.qtime, "db_engine": "mysql"},
                    norm={"user": self.user, "command_line": line[:500]}, fmt="mysql")


def parse_postgres_csv_row(row: Dict[str, str]) -> Optional[Dict]:
    if "log_time" not in row or "error_severity" not in row:
        return None
    conn = row.get("connection_from") or ""
    ip = conn.rsplit(":", 1)[0] if conn else None
    ip = ip if ip and re.fullmatch(_IP, ip) else None
    msg = row.get("message") or ""
    sev = (row.get("error_severity") or "").upper()
    q = row.get("query") or ""
    failed_auth = "authentication failed" in msg.lower() or row.get("sql_state_code") in ("28P01", "28000")
    et = "authentication_failure" if failed_auth else "db_query"
    return _rec(et, "", ts=parse_any_ts((row.get("log_time") or "").replace(" UTC", "")), src=ip, user=row.get("user_name") or None,
                host=row.get("database_name"), service="postgresql",
                extra={"query": q or msg, "message": msg, "sql_state": row.get("sql_state_code", ""), "severity": sev,
                       "command_tag": row.get("command_tag", ""), "db_engine": "postgresql", "app": row.get("application_name", "")},
                norm={"outcome": "failure" if sev in ("ERROR", "FATAL", "PANIC") else "success", "command_line": (q or msg)[:500]},
                fmt="postgresql")


# ── RFC 5424 syslog ─────────────────────────────────────────────────────────────────────────────────────────────

# Structured data is optional here: many appliances omit the SD field entirely and write "HOST APP PROCID MSGID MSG".
_RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<ver>\d)\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+(?P<pid>\S+)\s+(?P<mid>\S+)\s+"
    r"(?:(?:-|(?:\[[^\s\]=]+(?:\s+[^\s\]=]+=\"[^\"]*\")+\])+)\s+)?(?P<msg>.*)$")


def parse_rfc5424(line: str) -> Optional[Dict]:
    """Returns the pieces of an RFC 5424 line: {'ts','host','app','pid','msg'} (not a record - the caller re-parses msg)."""
    m = _RFC5424.match(line)
    if not m:
        return None
    return {"ts": parse_any_ts(m["ts"]), "host": m["host"], "app": m["app"], "pid": m["pid"], "msg": m["msg"]}


# ── Linux auditd ────────────────────────────────────────────────────────────────────────────────────────────────

_AUDITD = re.compile(r"^type=(?P<type>[A-Z_0-9]+)\s+msg=audit\((?P<ts>\d+(?:\.\d+)?):\d+\):\s*(?P<body>.*)$")


def parse_auditd(line: str) -> Optional[Dict]:
    m = _AUDITD.match(line)
    if not m:
        return None
    typ, body = m["type"], m["body"]
    kv = {k: v.strip('"\'') for k, v in re.findall(r"(\w+)=((?:\"[^\"]*\")|(?:'[^']*')|\S+)", body)}
    inner = re.search(r"msg='([^']*)'", body)           # USER_* records nest their fields inside msg='...'
    if inner:
        kv.update({k: v.strip('"\'') for k, v in re.findall(r"(\w+)=((?:\"[^\"]*\")|\S+)", inner.group(1))})
    res = (kv.get("res") or kv.get("success") or "").lower()
    ok = res in ("success", "yes")
    bad = res in ("failed", "no", "fail")
    ip = kv.get("addr") or kv.get("hostname")
    ip = ip if ip and re.fullmatch(_IP, ip) else None
    acct = kv.get("acct")
    acct = None if acct in (None, "?", "(unknown)") else acct
    ts = _epoch(m["ts"])
    if typ in ("USER_LOGIN", "USER_AUTH", "USER_ERR", "USER_START", "CRED_ACQ", "USER_ACCT", "USER_CHAUTHTOK") and (ok or bad):
        et = "authentication_success" if ok else "authentication_failure"
        return _rec(et, line, ts=ts, src=ip, user=acct, host=None, service="auditd",
                    extra={"auditd_type": typ, "exe": kv.get("exe", ""), "op": kv.get("op", ""), "service": "ssh" if "ssh" in kv.get("exe", "") else "auditd"},
                    norm={"action": kv.get("op") or typ.lower()}, fmt="auditd")
    if typ == "EXECVE" or typ == "SYSCALL":
        return _rec("process_creation", line, ts=ts, user=kv.get("auid") if kv.get("auid") not in (None, "4294967295") else None, service="auditd",
                    extra={"auditd_type": typ, "image": kv.get("exe", ""), "command_line": " ".join(v for k, v in kv.items() if re.fullmatch(r"a\d+", k)),
                           "event_id": "1"}, norm={"action": typ.lower()}, fmt="auditd")
    return _rec("auditd_event", line, ts=ts, src=ip, user=acct, service="auditd", extra={"auditd_type": typ, "res": res}, fmt="auditd")
