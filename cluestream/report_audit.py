"""Integrity and consistency audit for a generated ClueStream report.

The audit re-hashes source files when they are available and checks internal
consistency.  It is an evidence check, not a certification.
"""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any, Dict, List


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_source(name: str, input_source: str, source_dir: str | None) -> Path | None:
    # A report is untrusted input: only a plain basename may be resolved.
    if not name or Path(name).name != name or name in (".", ".."):
        return None
    candidates: List[Path] = []
    bases: List[Path] = []
    if source_dir:
        bases.append(Path(source_dir))
    if input_source:
        src = Path(input_source)
        bases.append(src.parent if src.suffix else src)
    for base in bases:
        if base.is_file():
            candidates.append(base if base.name == name else base.parent / name)
            continue
        try:
            root = base.resolve()
            candidate = (root / name).resolve()
            if root in candidate.parents and candidate.is_file():
                return candidate
        except OSError:
            continue
    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def audit_report(report_path: str | Path, *, source_dir: str | None = None) -> Dict[str, Any]:
    """Audit a report JSON file and return a deterministic verdict dictionary."""
    path = Path(report_path)
    raw = path.read_text(encoding="utf-8", errors="replace")
    checks: List[Dict[str, str]] = []

    def add(name: str, status: str, detail: str) -> None:
        checks.append({"name": name, "status": status, "detail": detail})

    if any(token in raw for token in ("NaN", "Infinity")):
        add("json_strict", "FAIL", "report contains NaN or Infinity literals")
    else:
        add("json_strict", "PASS", "no NaN/Infinity literals")

    try:
        data: Dict[str, Any] = json.loads(raw)
    except ValueError as exc:
        add("json_parse", "FAIL", str(exc)[:200])
        return {"verdict": "FAIL", "report": path.name, "checks": checks,
                "epistemic_status": "OBSERVED"}
    add("json_parse", "PASS", "valid JSON")

    version = str(data.get("schema_version", ""))
    if version in ("1.0", "2.0"):
        add("schema_version", "PASS", f"schema_version={version}")
    else:
        add("schema_version", "FAIL", f"unexpected schema_version={version or 'missing'}")

    if version == "2.0":
        required = ("summary", "alerts", "incidents", "iocs", "evidence",
                    "risk_score", "detection_metrics", "ingestion")
        missing = [key for key in required if key not in data]
        add("canonical_keys", "PASS" if not missing else "FAIL",
            "all canonical keys present" if not missing else f"missing: {', '.join(missing)}")

        summary = data.get("summary") or {}
        alerts = data.get("alerts") or []
        incidents = data.get("incidents") or []
        if int(summary.get("alert_count", -1)) == len(alerts):
            add("alert_count", "PASS", f"{len(alerts)} alerts")
        else:
            add("alert_count", "FAIL", "summary.alert_count != len(alerts)")
        if int(summary.get("incident_count", -1)) == len(incidents):
            add("incident_count", "PASS", f"{len(incidents)} incidents")
        else:
            add("incident_count", "FAIL", "summary.incident_count != len(incidents)")

        iocs = data.get("iocs") or {}
        total = sum(len(v) for v in iocs.values() if isinstance(v, list))
        declared = int(summary.get("ioc_count", -1))
        if declared >= 0 and declared != total:
            add("ioc_count", "WARN", f"summary={declared}, listed={total}")
        else:
            add("ioc_count", "PASS", f"{total} IOC values listed")

        risk = (data.get("risk_score") or {}).get("risk_score")
        if isinstance(risk, (int, float)) and not math.isnan(float(risk)) and 0 <= float(risk) <= 100:
            add("risk_bounds", "PASS", f"risk_score={risk}")
        else:
            add("risk_bounds", "WARN", "risk_score missing or out of range")

    manifest = data.get("evidence") or {}
    files = manifest.get("files") or []
    if not files:
        add("evidence_manifest", "WARN", "no evidence files recorded")
    else:
        verified, missing, mismatched = 0, 0, 0
        input_source = str(data.get("input_source") or "")
        for entry in files:
            name = str(entry.get("filename") or "")
            digest = str(entry.get("sha256") or "")
            if not name or not digest:
                mismatched += 1
                continue
            candidate = _resolve_source(name, input_source, source_dir)
            if candidate is None:
                missing += 1
                continue
            if _sha256(candidate) == digest:
                verified += 1
            else:
                mismatched += 1
        detail = f"{verified} verified, {mismatched} mismatched, {missing} unavailable"
        status = "PASS" if mismatched == 0 and verified else ("WARN" if mismatched == 0 else "FAIL")
        add("evidence_hashes", status, detail)

    statuses = {check["status"] for check in checks}
    verdict = "FAIL" if "FAIL" in statuses else ("WARN" if "WARN" in statuses else "PASS")
    return {
        "verdict": verdict,
        "report": path.name,
        "scan_id": data.get("scan_id"),
        "schema_version": version,
        "checks": checks,
        "verification_note": "Evidence audit only; not a forensic chain of custody or certification.",
        "epistemic_status": "DERIVED",
    }


def format_audit(result: Dict[str, Any]) -> str:
    lines = [f"CLUESTREAM REPORT AUDIT — {result['verdict']}", "=" * 52]
    for check in result["checks"]:
        lines.append(f"  [{check['status']:<4}] {check['name']:<20} {check['detail']}")
    lines += ["", result["verification_note"]]
    return "\n".join(lines)
