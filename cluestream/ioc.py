"""
CLUESTREAM — Enhanced IOC Intelligence
Evidence-traced IOC extraction with relationships, context, and export.

IP Classification follows RFC 6890 (Special-Purpose IP Address Registries):
  - RFC 1918: Private (10/8, 172.16/12, 192.168/16)
  - RFC 5737: Documentation (192.0.2/24, 198.51.100/24, 203.0.113/24)
  - RFC 3849: IPv6 Documentation (2001:db8::/32)
  - RFC 6598: CGNAT (100.64.0.0/10)
  - RFC 3927: Link-Local (169.254/16, fe80::/10)
  - RFC 1122: Loopback (127/8, ::1)

For IOC scoring purposes:
  - "External" = Public OR Documentation (anything not internal/loopback/link-local)
  - Documentation IPs in production logs are anomalous (test data leak or misconfig)
    and should be flagged, not penalized.
"""
from __future__ import annotations

import re
from collections import defaultdict
from functools import lru_cache
from ipaddress import ip_address, ip_network
from typing import Any, Dict, List, Optional, Set

# PERF: IP literals repeat heavily across large log corpora (the same source /
# destination IPs appear on most lines). Parsing each occurrence is pure work;
# memoising by the literal string keeps results identical while avoiding tens of
# thousands of redundant ipaddress object constructions.
@lru_cache(maxsize=65536)
def _parse_ip(value: str):
    try:
        return ip_address(value)
    except ValueError:
        return None


# ─── Patterns ────────────────────────────────────────────────────────────────

_URL_PAT      = re.compile(r'https?://[^\s"<>]+')
# Require dotted domain labels and an alphabetic TLD; this stops trailing dots
# and numeric/punctuation "TLDs" from being captured as email addresses.
_EMAIL_PAT    = re.compile(
    r'(?<![\w.+-])[\w.+-]{1,64}@'
    r'(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b'
)
_URL_TRAILING_PUNCT = ".,;:!?\"'>]}"

# AUD-IOC-01: XML namespace / schema URIs are document identifiers, not
# infrastructure an attacker controls. They are extremely common in Windows
# Event Log XML and must never be surfaced as threat domains or URLs.
_NAMESPACE_HOSTS = frozenset(x.lower() for x in (
    "schemas.microsoft.com", "www.w3.org", "schemas.xmlsoap.org",
    "xml.apache.org", "docs.oasis-open.org", "schemas.openxmlformats.org",
    "uri.ietf.org", "www.iana.org", "purl.org", "xmlns.com",
))
_NAMESPACE_PATH = re.compile(r"(?:/(?:win|2004|2006|2008|2009|2010|2011|2012|2013|2014|2015|2016|2017|2018|2019|2020|xml|schemas|wss|oasis|spec|ns|rdf|foaf|dc|terms)\b)|(?:xmlschema|xmlns|soap|wsdl)", re.I)


def _host_of_url(value: str) -> str:
    """Best-effort URL host without importing urllib at module import time."""
    m = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://([^/?#]+)", value)
    if not m:
        return ""
    host = m.group(1).rsplit("@", 1)[-1]
    if host.startswith("["):
        return host[1:].split("]", 1)[0].lower()
    return host.split(":", 1)[0].lower().rstrip(".")


def _is_namespace(value: str) -> bool:
    """True for XML namespace/schema identifiers (URL or bare host)."""
    host = _host_of_url(value) or value.strip().lower().rstrip(".")
    if host in _NAMESPACE_HOSTS:
        return True
    return bool(_NAMESPACE_PATH.search(value))


# AUD-IOC-03: cloud resource identifiers retain their own entity type.
_AWS_ARN_PAT = re.compile(r"\barn:aws(?:-[a-z0-9-]+)?:[a-z0-9-]+:[a-z0-9-]*:\d{12}:[^\s\"'<>]+")
_AWS_RESOURCE_PAT = re.compile(r"\b(?:eni|i|sg|vpc|s3|bucket)-[0-9a-f]{8,17}\b", re.I)


def _clean_url(value: str) -> str:
    """Drop sentence punctuation captured after a URL (keep balanced parens)."""
    url = value.rstrip(_URL_TRAILING_PUNCT)
    while url.endswith(")") and url.count(")") > url.count("("):
        url = url[:-1].rstrip(_URL_TRAILING_PUNCT)
    return url
_MD5_PAT      = re.compile(r'\b[a-fA-F0-9]{32}\b')
_SHA1_PAT     = re.compile(r'\b[a-fA-F0-9]{40}\b')
_SHA256_PAT   = re.compile(r'\b[a-fA-F0-9]{64}\b')
_WIN_PATH_PAT = re.compile(r'[A-Za-z]:\\[^\s,"\'<>|*?]+')
_UNC_PATH_PAT = re.compile(r'\\\\[A-Za-z0-9_.]+\\[^\s,"\'<>|*?]+')
_REG_PAT      = re.compile(r'HK(?:LM|CU|CR|U|CC)\\[^\s,"\'<>|*?]+')
_HOST_PAT     = re.compile(
    r'(?<![\w.-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.){1,10}[a-zA-Z]{2,24}\b'
)
_PROC_PAT     = re.compile(
    r'\b(?:cmd\.exe|powershell\.exe|pwsh\.exe|wscript\.exe|cscript\.exe|'
    r'mshta\.exe|rundll32\.exe|regsvr32\.exe|certutil\.exe|bitsadmin\.exe|'
    r'msiexec\.exe|svchost\.exe|lsass\.exe|explorer\.exe|tasklist\.exe|'
    r'whoami\.exe|net\.exe|netstat\.exe|wmic\.exe|reg\.exe|sc\.exe)\b',
    re.I,
)
_FILENAME_PAT = re.compile(
    r'\b(?:[A-Za-z0-9_][A-Za-z0-9._-]*\.(?:exe|dll|sys|bat|cmd|ps1|psm1|vbs|js|'
    r'msi|scr|cpl|drv|ocx|sh|py|jar|log|txt|json|xml|yaml|yml|ini|conf|cfg|'
    r'dat|zip|rar|7z|tar|gz|bz2|iso|img|vhd|vhdx|apk|ipa|jar|war|ear|class|'
    r'pdf|doc|docx|xls|xlsx|ppt|pptx|png|jpg|jpeg|gif|bmp|svg|html|css|'
    r'php|aspx|asp|jsp|htm|bak|tmp|key|pem|pfx|p12|cer|crt|cert|hash|csv|tsv|'
    r'toml|lock|md|rst|svg|bin|elf|o|a|so|dylib|dll\.lib))\b',
    re.I,
)

NON_DOMAIN_EXTS = {
    "exe","dll","sys","bat","cmd","ps1","psm1","vbs","js","msi","scr","cpl",
    "drv","ocx","sh","py","jar","log","txt","json","xml","yaml","yml","ini",
    "conf","cfg","dat","zip","rar","7z","tar","gz","bz2","iso","img","vhd",
    "vhdx","apk","ipa","war","ear","class","bin","elf","o","a","so","dylib",
    "pdf","doc","docx","xls","xlsx","ppt","pptx","png","jpg","jpeg","gif",
    "bmp","svg","html","css","php","aspx","asp","jsp","htm","bak","tmp",
    "key","pem","pfx","p12","cer","crt","cert","hash","csv","tsv","toml",
    "lock","md","rst","example","generic","invalid","localhost",
}
_NON_DOMAIN_LITERALS = frozenset({"asp.net", "ado.net", "vb.net"})


# ─── IP Classification (RFC 6890) ─────────────────────────────────────────────

_PRIVATE_NETS = [
    ip_network("10.0.0.0/8"),
    ip_network("172.16.0.0/12"),
    ip_network("192.168.0.0/16"),
]
_DOC_NETS = [
    ip_network("192.0.2.0/24"),       # TEST-NET-1 (RFC 5737)
    ip_network("198.51.100.0/24"),    # TEST-NET-2 (RFC 5737)
    ip_network("203.0.113.0/24"),     # TEST-NET-3 (RFC 5737)
]
_CGNAT_NETS = [
    ip_network("100.64.0.0/10"),      # RFC 6598
]
_BENCHMARK_NETS = [
    ip_network("198.18.0.0/15"),      # RFC 2544
]
_IPV6_DOC_NETS = [
    ip_network("2001:db8::/32"),      # RFC 3849
]
_IPV6_PRIVATE_NETS = [
    ip_network("fc00::/7"),           # ULA
]


def classify_ip(value: str) -> str:
    """Classify an IP address using the shared, offline cluestream.ipclass registry.

    Returns the historical title-case label (Public | Private | Documentation |
    CGNAT | Benchmark | Loopback | Link-Local | Multicast | Reserved | Invalid).
    The label describes *scope only*; it is never a reputation verdict.
    """
    from .ipclass import classify_ip_scope, legacy_ioc_label
    return legacy_ioc_label(classify_ip_scope(value))


def is_external_ip(value: str) -> bool:
    """True for 'external' IOC scopes: Public or Documentation (scope only, not reputation)."""
    from .ipclass import classify_ip_scope, is_external_scope
    return is_external_scope(classify_ip_scope(value))


# Backward-compatible alias
def _is_public_ip(value: str) -> bool:
    return is_external_ip(value)


KNOWN_BENIGN_HASHES: Dict[str, Dict] = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
        "algorithm": "SHA256",
        "description": "SHA256 of empty file",
        "source": "CLUESTREAM built-in",
    },
    "d41d8cd98f00b204e9800998ecf8427e": {
        "algorithm": "MD5",
        "description": "MD5 of empty string",
        "source": "CLUESTREAM built-in",
    },
    "da39a3ee5e6b4b0d3255bfef95601890afd80709": {
        "algorithm": "SHA1",
        "description": "SHA1 of empty string",
        "source": "CLUESTREAM built-in",
    },
}


# ─── Confidence Engine ────────────────────────────────────────────────────────

def _ioc_confidence(
    value: str,
    ioc_type: str,
    occurrences: int = 1,
    alert_linked: bool = False,
) -> str:
    """
    Score an OBSERVATION confidence: Low / Medium / High.

    AUD-IOC-04: this measures how strongly the *extraction and scope* support
    treating the value as a useful observable. It is NOT a maliciousness score
    and NOT external reputation. Repeats add evidence strength for the
    observation only; no entity is declared malicious by this function.

    Base: 10 (unlinked) or 30 (alert-linked).
    Occurrence bonus: +15 (2-4x), +30 (5+x).
    Type bonus:
      - IP Public:       +20
      - IP Documentation: +5  (anomalous in production, worth attention)
      - IP Private:      -15
      - IP CGNAT/Benchmark: -10
      - Hash/URL:        +20
      - Domain/Email:    +10
    Thresholds: >=65 High, >=40 Medium, else Low.
    """
    score = 30 if alert_linked else 10
    if occurrences >= 5:
        score += 30
    elif occurrences >= 2:
        score += 15

    if ioc_type == "ip":
        cat = classify_ip(value)
        if cat == "Public":
            score += 20
        elif cat == "Documentation":
            score += 5       # Anomalous in prod logs — flag, don't penalize
        elif cat == "Private":
            score -= 15
        elif cat in ("CGNAT", "Benchmark", "Reserved"):
            score -= 10
        elif cat == "Loopback" or cat == "Link-Local":
            score -= 20
    elif ioc_type in ("hash", "url"):
        score += 20
    elif ioc_type in ("domain", "email"):
        score += 10

    if score >= 65:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


# ─── Extractor ───────────────────────────────────────────────────────────────

class IOCExtractor:

    def extract(
        self,
        events: List,
        alerts: Optional[List[Dict]] = None,
    ) -> Dict[str, Any]:
        alerts = alerts or []

        # Build alert-linked entity set (expanded)
        linked: Set[str] = set()
        for alert in alerts:
            for key in (
                "source_ip", "dest_ip", "username", "hostname",
                "successful_username", "target_username",
            ):
                val = alert.get(key)
                if val:
                    linked.add(str(val))
            for item in (alert.get("targeted_accounts") or []):
                linked.add(str(item))
            for item in (alert.get("hosts") or []):
                linked.add(str(item))
            for item in (alert.get("source_ips") or []):
                linked.add(str(item))

        # Buckets
        buckets: Dict[str, Dict[str, dict]] = {
            "ip_addresses":  {},
            "domains":       {},
            "urls":          {},
            "emails":        {},
            "md5_hashes":    {},
            "sha1_hashes":   {},
            "sha256_hashes": {},
            "windows_paths": {},
            "registry_keys": {},
            "hostnames":     {},
            "processes":     {},
            "usernames":     {},
            "ports":         {},
            "filenames":     {},
            "cloud_resources": {},
            "aws_arns":        {},
            "invalid_ips":     {},
        }

        # Timestamps for first/last seen
        first_seen: Dict[str, str] = {}
        last_seen:  Dict[str, str] = {}
        source_map: Dict[str, Set[str]] = defaultdict(set)

        # Track domains already added (for hostname dedup)
        domains_seen: Set[str] = set()

        # AUD-IOC-02: collect identities up front. A dotted username such as
        # "a.brown" matches the generic hostname regex and used to be emitted
        # BOTH as a username and as a "domain" (with a different confidence).
        known_usernames: Set[str] = set()
        for ev in events:
            d = ev if isinstance(ev, dict) else ev.to_dict()
            for key in ("username", "successful_username"):
                if d.get(key):
                    known_usernames.add(str(d[key]).strip().lower())
            extra_e = d.get("extra", {}) or {}
            for key in ("user", "targetusername", "subjectusername", "accountname"):
                if extra_e.get(key):
                    known_usernames.add(str(extra_e[key]).strip().lower())

        def _add(bucket: str, value: str, source: str, timestamp: Optional[str] = None,
                 structured: bool = False):
            if not value:
                return
            if bucket == "hostnames":
                value = str(value).strip().rstrip(":")
                if not value:
                    return
            # AUD-IOC-05: validate IP literals. Never label an invalid value as
            # an IP address; keep the raw observable in its own bucket instead.
            if bucket == "ip_addresses":
                if _parse_ip(str(value).strip().strip("[]").split("%")[0]) is None:
                    bucket = "invalid_ips"
            # AUD-IOC-01: never promote a document namespace URI to infrastructure.
            if bucket in ("urls", "domains", "hostnames") and _is_namespace(value):
                return
            # Ports may be single digits (1-9); the short-value guard applies
            # to every other bucket.
            if bucket != "ports" and len(value) < 2:
                return
            # Port validation
            if bucket == "ports":
                try:
                    p = int(value)
                    if not (1 <= p <= 65535):
                        return
                    value = str(p)
                except (ValueError, TypeError):
                    return
            # Hash: skip known benign
            if bucket in ("md5_hashes", "sha1_hashes", "sha256_hashes"):
                if value.lower() in KNOWN_BENIGN_HASHES:
                    return
            rec = buckets[bucket]
            if value not in rec:
                rec[value] = {"count": 0, "structured": structured, "raw": value}
            rec[value]["count"] += 1
            rec[value]["structured"] = rec[value]["structured"] or structured
            key = f"{bucket}:{value}"
            source_map[key].add(source)
            if timestamp:
                if key not in first_seen or timestamp < first_seen[key]:
                    first_seen[key] = timestamp
                if key not in last_seen or timestamp > last_seen[key]:
                    last_seen[key] = timestamp

        def _ev_dict(ev) -> Dict:
            return ev if isinstance(ev, dict) else ev.to_dict()

        for ev in events:
            d = _ev_dict(ev)
            raw = d.get("raw", "")
            source = d.get("source_file", "")
            ts = str(d.get("timestamp", "")) if d.get("timestamp") else None
            extra = d.get("extra", {}) or {}

            # ── From structured fields ──
            if d.get("source_ip"):
                _add("ip_addresses", d["source_ip"], source, ts, structured=True)
            if d.get("dest_ip"):
                _add("ip_addresses", d["dest_ip"], source, ts, structured=True)
            if d.get("username"):
                _add("usernames", d["username"], source, ts, structured=True)
            if d.get("hostname"):
                _add("hostnames", d["hostname"], source, ts, structured=True)
                domains_seen.add(d["hostname"].lower())
            if d.get("port"):
                _add("ports", str(d["port"]), source, ts, structured=True)

            domain = extra.get("domain", "")
            if domain:
                _add("domains", domain, source, ts, structured=True)
                domains_seen.add(domain.lower())

            # AUD-IOC-03: cloud resources and AWS ARNs keep their own type.
            for arn in _AWS_ARN_PAT.findall(raw):
                _add("aws_arns", arn[:256], source, ts)
            for rid in _AWS_RESOURCE_PAT.findall(raw):
                _add("cloud_resources", rid, source, ts, structured=True)
            cid = extra.get("container_id") or extra.get("container")
            if cid:
                _add("cloud_resources", str(cid)[:128], source, ts, structured=True)

            # Filename from structured fields
            for fname_key in ("filename", "file", "image", "exe"):
                fname = extra.get(fname_key, "")
                if fname:
                    # Extract just the filename from a path
                    basename = fname.replace("\\", "/").rsplit("/", 1)[-1]
                    if basename and len(basename) > 2:
                        _add("filenames", basename, source, ts)

            # ── From raw text ──
            for url in _URL_PAT.findall(raw):
                _add("urls", _clean_url(url)[:256], source, ts)

            for email in _EMAIL_PAT.findall(raw):
                _add("emails", email, source, ts)

            # Hashes: longest first to avoid partial matches
            for h in _SHA256_PAT.findall(raw):
                _add("sha256_hashes", h.lower(), source, ts)
            for h in _SHA1_PAT.findall(raw):
                _add("sha1_hashes", h.lower(), source, ts)
            for h in _MD5_PAT.findall(raw):
                _add("md5_hashes", h.lower(), source, ts)

            for path in _WIN_PATH_PAT.findall(raw):
                _add("windows_paths", path[:200], source, ts)
            for path in _UNC_PATH_PAT.findall(raw):
                _add("windows_paths", path[:200], source, ts)
            for reg in _REG_PAT.findall(raw):
                _add("registry_keys", reg[:200], source, ts)
            for proc in _PROC_PAT.findall(raw):
                _add("processes", proc.lower(), source, ts)

            # Filenames from raw
            for fname in _FILENAME_PAT.findall(raw):
                _add("filenames", fname, source, ts)

            # Hostname/domain extraction from raw (avoid duplicates)
            for host in _HOST_PAT.findall(raw):
                ext = host.rsplit(".", 1)[-1].lower()
                if ext in NON_DOMAIN_EXTS or host.lower() in _NON_DOMAIN_LITERALS:
                    continue
                if not _is_valid_hostname(host):
                    continue
                # Skip if it's actually an IP
                if _parse_ip(host) is not None:
                    continue
                # Dedup: skip known hostnames AND identities (AUD-IOC-02).
                if host.lower() in domains_seen or host.lower() in known_usernames:
                    continue
                _add("domains", host, source, ts)
                domains_seen.add(host.lower())

        # ── Build structured IOC list with metadata ──
        # Keys are "bucket:value" so the same value found in two buckets
        # (e.g. an IP seen as both a domain and an IP) cannot overwrite one
        # another. The value itself is retained in the record for consumers.
        ioc_details: Dict[str, Dict] = {}

        for bucket_name, records in buckets.items():
            for value, meta in records.items():
                count = meta["count"]
                is_linked = value in linked
                ioc_type = _bucket_to_type(bucket_name)
                confidence = _ioc_confidence(value, ioc_type, count, is_linked)

                ip_cat = None
                non_routable = False
                if bucket_name == "ip_addresses":
                    ip_cat = classify_ip(value)
                    non_routable = ip_cat not in ("Public", "Documentation")

                key = f"{bucket_name}:{value}"
                structured = bool(meta.get("structured"))
                ioc_details[key] = {
                    "value":        value,
                    "raw_value":    meta.get("raw", value),   # original, unnormalised
                    "type":         ioc_type,
                    "subtype":      bucket_name,
                    # AUD-IOC-04: these concepts are deliberately separate.
                    # `confidence` is retained for compatibility but is an
                    # OBSERVATION confidence (extraction + scope), never a
                    # maliciousness verdict. No offline reputation is consulted.
                    "confidence":   confidence,
                    "confidence_kind": "observation",
                    "extraction_source": "structured" if structured else "text",
                    "extraction_confidence": "High" if structured else "Medium",
                    "classification_confidence": "High" if structured else "Medium",
                    "maliciousness": "Unassessed",
                    "occurrences":  count,
                    "source_file_count": len(source_map[key]),
                    "alert_linked": is_linked,
                    "ip_category":  ip_cat,
                    "non_routable": non_routable,
                    "is_external":  (not non_routable) if ip_cat else None,
                    "first_seen":   first_seen.get(key),
                    "last_seen":    last_seen.get(key),
                    "source_files": sorted(source_map[key])[:5],
                }

        # Category-keyed flat lists are kept for backwards compatibility.
        flat: Dict[str, List[str]] = {k: sorted(v.keys()) for k, v in buckets.items()}
        flat["hashes"] = sorted(
            set(list(buckets["md5_hashes"].keys())
                + list(buckets["sha1_hashes"].keys())
                + list(buckets["sha256_hashes"].keys()))
        )

        # External IP count (for scoring.py to consume)
        external_ips = [
            v for v in buckets["ip_addresses"]
            if is_external_ip(v)
        ]

        return {
            **flat,
            "ioc_details":     ioc_details,
            "unique_total":    len(ioc_details),
            "external_ips":    sorted(external_ips),
            "external_ip_count": len(external_ips),
            "alert_linked":    sorted(d["value"] for d in ioc_details.values() if d["alert_linked"]),
            "high_confidence": sorted(
                d["value"] for d in ioc_details.values() if d["confidence"] == "High"
            ),
        }


def _bucket_to_type(bucket: str) -> str:
    return {
        "ip_addresses":  "ip",
        "domains":       "domain",
        "urls":          "url",
        "emails":        "email",
        "md5_hashes":    "hash",
        "sha1_hashes":   "hash",
        "sha256_hashes": "hash",
        "windows_paths": "path",
        "registry_keys": "registry",
        "hostnames":     "hostname",
        "processes":     "process",
        "usernames":     "username",
        "ports":         "port",
        "filenames":     "filename",
        "cloud_resources": "cloud_resource",
        "aws_arns":        "aws_arn",
        "invalid_ips":     "invalid_ip",
    }.get(bucket, "unknown")


_HOST_LABEL = re.compile(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?$')


def _is_valid_hostname(host: str) -> bool:
    if len(host) > 255 or len(host) < 4:
        return False
    labels = host.rstrip(".").split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not label or len(label) > 63:
            return False
        if not _HOST_LABEL.match(label):
            return False
    return True


# ─── Public API ──────────────────────────────────────────────────────────────

def extract_iocs(events: List, alerts: Optional[List[Dict]] = None) -> Dict[str, Any]:
    """Entry point: extract and return structured IOC dict."""
    return IOCExtractor().extract(events, alerts=alerts)   
