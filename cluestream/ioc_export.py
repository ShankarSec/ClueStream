"""IOC export: CSV (spreadsheet-safe) and STIX 2.1 bundles.

The IOCs are *observables extracted from the logs*, not verified malicious indicators: private/internal addresses can appear, and
the STIX indicators say so (``indicator_types: anomalous-activity``, low confidence, an explanatory description).
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import uuid
from pathlib import Path
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .core.constants import IOC_CATEGORIES, VERSION

_NS = uuid.UUID("0b0d1c3e-7f61-4c55-8a2c-5d6e7f8091a2")
_LABELS = dict(IOC_CATEGORIES)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value: Any) -> str:
    s = str(value)
    # Neutralise spreadsheet formula injection. Check the raw value (so tab/CR
    # prefixes keep their existing handling) and the whitespace-trimmed value
    # (some spreadsheet parsers trim leading spaces/newlines before evaluating
    # a cell, which would otherwise turn " =cmd" into a formula).
    unsafe = s.startswith(_FORMULA_PREFIXES) or s.lstrip().startswith(("=", "+", "-", "@"))
    return "'" + s if unsafe else s


def iocs_to_csv(iocs: Dict[str, Any]) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["category", "type", "value"])
    for key, label in IOC_CATEGORIES:
        for v in iocs.get(key, []) or []:
            w.writerow([_csv_safe(label), _csv_safe(key), _csv_safe(v)])
    return out.getvalue()


def _q(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace("'", "\\'")


def _pattern(key: str, v: str) -> Optional[str]:
    v = str(v)
    if key == "ip_addresses":
        try:
            kind = "ipv6-addr" if ipaddress.ip_address(v).version == 6 else "ipv4-addr"
        except ValueError:
            return None
        return f"[{kind}:value = '{_q(v)}']"
    if key == "ports":
        try:
            return f"[network-traffic:dst_port = {int(v)}]"
        except (TypeError, ValueError):
            return None
    if key == "windows_paths":
        return f"[file:path = '{_q(v)}']"
    return {
        "domains": f"[domain-name:value = '{_q(v)}']",
        "hostnames": f"[domain-name:value = '{_q(v)}']",
        "urls": f"[url:value = '{_q(v)}']",
        "emails": f"[email-addr:value = '{_q(v)}']",
        "md5_hashes": f"[file:hashes.MD5 = '{_q(v)}']",
        "sha1_hashes": f"[file:hashes.'SHA-1' = '{_q(v)}']",
        "sha256_hashes": f"[file:hashes.'SHA-256' = '{_q(v)}']",
        "filenames": f"[file:name = '{_q(v)}']",
        "registry_keys": f"[windows-registry-key:key = '{_q(v)}']",
        "processes": f"[process:name = '{_q(v)}']",
        "usernames": f"[user-account:account_login = '{_q(v)}']",
    }.get(key)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def iocs_to_stix(iocs: Dict[str, Any], scan_id: str = "", created: Optional[str] = None) -> Dict[str, Any]:
    ts = created or _now()
    identity_id = "identity--" + str(uuid.uuid5(_NS, "cluestream"))
    objects: List[Dict[str, Any]] = [{
        "type": "identity", "spec_version": "2.1", "id": identity_id, "created": ts, "modified": ts,
        "name": f"CLUESTREAM {VERSION}", "identity_class": "system"}]
    refs: List[str] = []
    for key, _label in IOC_CATEGORIES:
        for v in iocs.get(key, []) or []:
            pat = _pattern(key, v)
            if not pat:
                continue
            oid = "indicator--" + str(uuid.uuid5(_NS, f"{key}:{v}"))
            objects.append({
                "type": "indicator", "spec_version": "2.1", "id": oid, "created": ts, "modified": ts, "created_by_ref": identity_id,
                "name": f"{_LABELS.get(key, key)}: {str(v)[:100]}", "pattern": pat, "pattern_type": "stix", "valid_from": ts,
                "indicator_types": ["anomalous-activity"], "confidence": 30,
                "description": "Observable extracted from log analysis by CLUESTREAM; it has not been verified as malicious.",
                "x_cluestream_scan_id": scan_id})
            refs.append(oid)
    objects.append({
        "type": "report", "spec_version": "2.1", "id": "report--" + str(uuid.uuid5(_NS, f"report:{scan_id}")), "created": ts, "modified": ts,
        "created_by_ref": identity_id, "name": f"CLUESTREAM analysis {scan_id}".strip(), "published": ts, "report_types": ["threat-report"],
        "object_refs": refs or [identity_id]})
    return {"type": "bundle", "id": "bundle--" + str(uuid.uuid5(_NS, f"bundle:{scan_id}:{len(refs)}")), "objects": objects}


def _open_secure(path: str, newline=None):
    """Write owner-only files: IOC exports contain sensitive extracted observables.

    POSIX ``mode`` only applies when a file is first created, so a pre-existing
    export (or a symlink planted in the output directory) must not keep its old
    permissions or redirect the write.  enforce them explicitly after open.
    """
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Fail closed on a symlink target when the platform supports O_NOFOLLOW.
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(p), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.chmod(p.parent, 0o700)
    except Exception:
        os.close(fd)
        raise
    return os.fdopen(fd, "w", encoding="utf-8", newline=newline)


def save_ioc_csv(result_dict: Dict[str, Any], path: str) -> None:
    with _open_secure(path, newline="") as f:
        f.write(iocs_to_csv(result_dict.get("iocs", {})))


def save_stix(result_dict: Dict[str, Any], path: str) -> None:
    bundle = iocs_to_stix(result_dict.get("iocs", {}), str(result_dict.get("scan_id", "")))
    with _open_secure(path) as f:
        json.dump(bundle, f, indent=2)
