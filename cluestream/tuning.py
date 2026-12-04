"""Evidence-derived pilot tuning advisory (Phase 7).

Reads a canonical ``incident_report.json`` and produces a deterministic set of
thresholds to review, suppression candidates, coverage gaps and a pilot
next-step checklist. Every number is derived from the supplied report; no new
facts or invented benchmark values are introduced. Suggestions are labelled
HYPOTHESIS/ADVISORY, consistent with the project's evidence language.
"""
from __future__ import annotations

import statistics
from collections import Counter
from typing import Any, Dict, List

from .core.constants import PRODUCT, VERSION

__all__ = ["build_tuning_report", "render_tuning_report"]

THRESHOLD_KEYS: Dict[str, str] = {
    "SSH_BRUTEFORCE": "detection.ssh_bruteforce.threshold",
    "AUTH_BRUTE_FORCE": "detection.ssh_bruteforce.threshold",
    "HTTP_BRUTEFORCE": "detection.http_bruteforce.threshold",
    "WEB_RECON": "detection.web_recon.threshold",
    "WEB_RECONNAISSANCE": "detection.web_recon.threshold",
    "PORT_SCAN": "detection.port_scan.threshold",
    "DNS_TUNNELING": "detection.dns_tunneling.threshold",
}
SUPPRESSION_KEYS: Dict[str, str] = {
    "source_ip": "suppression.source_ips",
    "username": "suppression.usernames",
    "hostname": "suppression.hostnames",
}
SUPPRESSION_FIELD_NAMES: Dict[str, str] = {
    "source_ip": "source_ips",
    "username": "usernames",
    "hostname": "hostnames",
}
HIGH_SEVERITIES = {"HIGH", "CRITICAL"}


def _number(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def build_tuning_report(report: Dict[str, Any]) -> Dict[str, Any]:
    """Derive tuning guidance from one canonical analysis report."""
    if not isinstance(report, dict):
        raise ValueError("tuning input must be a canonical report JSON object")

    summary = report.get("summary") or {}
    metrics = report.get("metrics") or {}
    ingestion = report.get("ingestion") or {}
    alerts = [a for a in (report.get("alerts") or []) if isinstance(a, dict)]
    total_alerts = len(alerts)

    severity_counts: Counter = Counter()
    by_rule: Dict[str, Dict[str, Any]] = {}
    high_values: Dict[str, set] = {field: set() for field in SUPPRESSION_KEYS}
    low_values: Dict[str, Counter] = {field: Counter() for field in SUPPRESSION_KEYS}
    low_confidence = 0
    single_evidence = 0

    for alert in alerts:
        severity = str(alert.get("severity") or "UNKNOWN").upper()
        severity_counts[severity] += 1
        confidence = _number(alert.get("confidence"))
        evidence_count = _int(alert.get("evidence_count"))
        occurrence_count = _int(alert.get("occurrence_count"))
        if confidence < 60:
            low_confidence += 1
        if evidence_count <= 1:
            single_evidence += 1

        rule = str(alert.get("detection_rule") or alert.get("alert_type") or "UNKNOWN")
        entry = by_rule.setdefault(rule, {
            "detector": rule,
            "count": 0,
            "severity_counts": Counter(),
            "confidences": [],
            "evidence_counts": [],
            "occurrence_counts": [],
        })
        entry["count"] += 1
        entry["severity_counts"][severity] += 1
        entry["confidences"].append(confidence)
        entry["evidence_counts"].append(evidence_count)
        if occurrence_count > 0:
            entry["occurrence_counts"].append(occurrence_count)

        for field in SUPPRESSION_KEYS:
            value = str(alert.get(field) or "").strip()
            if not value:
                continue
            if severity in HIGH_SEVERITIES:
                high_values[field].add(value)
            elif confidence < 60:
                low_values[field][value] += 1

    detector_breakdown: List[Dict[str, Any]] = []
    for rule, entry in by_rule.items():
        confs = sorted(entry["confidences"])
        detector_breakdown.append({
            "detector": rule,
            "count": entry["count"],
            "severity_counts": dict(sorted(entry["severity_counts"].items())),
            "median_confidence": round(statistics.median(confs), 1) if confs else 0.0,
            "max_confidence": round(max(confs), 1) if confs else 0.0,
            "evidence_count_max": max(entry["evidence_counts"]) if entry["evidence_counts"] else 0,
            "provenance": "OBSERVED",
        })
    detector_breakdown.sort(key=lambda d: (-d["count"], d["detector"]))

    threshold_guidance: List[Dict[str, Any]] = []
    for item in detector_breakdown:
        config_key = THRESHOLD_KEYS.get(item["detector"])
        if not config_key:
            continue
        rule_entry = by_rule[item["detector"]]
        occurrences = sorted(rule_entry["occurrence_counts"])
        median_occ = round(statistics.median(occurrences), 1) if occurrences else 0.0
        threshold_guidance.append({
            "detector": item["detector"],
            "config_key": config_key,
            "observed_alert_count": item["count"],
            "observed_occurrence_min": occurrences[0] if occurrences else 0,
            "observed_occurrence_median": median_occ,
            "observed_occurrence_max": occurrences[-1] if occurrences else 0,
            "suggestion": (
                f"Review {config_key}: observed occurrences are "
                f"{occurrences[0] if occurrences else 0}-{occurrences[-1] if occurrences else 0} "
                f"(median {median_occ}). Raise it only after confirming false positives; "
                "lower it only when a specific missed case is documented."
            ),
            "provenance": "HYPOTHESIS (advisory, derived from observed alerts)",
        })
    threshold_guidance.sort(key=lambda d: (-d["observed_alert_count"], d["config_key"]))

    suppression_candidates: List[Dict[str, Any]] = []
    for field, counter in low_values.items():
        for value, count in counter.items():
            if count < 2 or value in high_values[field]:
                continue
            suppression_candidates.append({
                "field": field,
                "value": value,
                "low_confidence_alert_count": count,
                "config_key": SUPPRESSION_KEYS[field],
                "list_name": SUPPRESSION_FIELD_NAMES[field],
                "suggestion": (
                    f"Verify {value} is a known benign source, then consider "
                    f"suppression.{SUPPRESSION_FIELD_NAMES[field]}. "
                    "Never allowlist a source seen in HIGH/CRITICAL alerts "
                    "(checked against this report only)."
                ),
                "provenance": "INFERRED (advisory, from low-confidence alerts)",
            })
    suppression_candidates.sort(
        key=lambda d: (-d["low_confidence_alert_count"], d["field"], d["value"])
    )

    sigma = ((report.get("detection_metrics") or {}).get("sigma") or {})
    issues = [i for i in (sigma.get("issues") or [])]
    quality = _number(ingestion.get("ingestion_quality"), 100.0)
    status = str(summary.get("analysis_status") or "")
    gaps: List[Dict[str, str]] = []
    if status and "SUCCESS" not in status.upper():
        gaps.append({
            "type": "analysis_status",
            "detail": f"analysis_status={status!r}: review before tuning thresholds",
            "provenance": "OBSERVED",
        })
    if quality < 100:
        gaps.append({
            "type": "ingestion_quality",
            "detail": f"ingestion quality {quality}% — fix parsing before trusting absence of alerts",
            "provenance": "OBSERVED",
        })
    if _int(ingestion.get("parse_failures")) > 0:
        gaps.append({
            "type": "parse_failures",
            "detail": f"{_int(ingestion.get('parse_failures'))} parse failure(s) reported",
            "provenance": "OBSERVED",
        })
    for issue in issues[:10]:
        gaps.append({
            "type": "sigma_issue",
            "detail": str(issue)[:240],
            "provenance": "OBSERVED",
        })

    fp_ratio = round(100.0 * low_confidence / total_alerts, 1) if total_alerts else 0.0
    next_steps: List[str] = []
    if gaps:
        next_steps.append("Resolve the data-quality/coverage gaps above before adjusting thresholds.")
    for candidate in suppression_candidates[:3]:
        next_steps.append(candidate["suggestion"])
    for guidance in threshold_guidance[:3]:
        next_steps.append(guidance["suggestion"])
    if not next_steps:
        next_steps.append(
            "Baseline looks clean: keep the current configuration, capture this report, "
            "and re-run tune after the next pilot window."
        )
    next_steps.append("Re-run `cluestream analyze`, then `cluestream diff <old> <new>` to compare effects.")
    next_steps.append("Run `cluestream coverage` and `cluestream quality` to measure detection coverage.")

    return {
        "product": PRODUCT,
        "product_version": VERSION,
        "schema_version": "1.0",
        "scan_id": str(report.get("scan_id") or ""),
        "analysis_status": status,
        "provenance_note": (
            "All figures are derived from the supplied report. Threshold and suppression "
            "items are analyst leads (HYPOTHESIS/INFERRED), not proof of maliciousness or "
            "validated benchmark values."
        ),
        "observed": {
            "parsed_events": _int(metrics.get("parsed_events")),
            "malformed_events": _int(metrics.get("malformed_events")),
            "alerts": total_alerts,
            "incidents": _int(metrics.get("incidents")),
            "attack_chains": _int(metrics.get("attack_chains")),
            "iocs": _int(metrics.get("iocs")),
            "source_files": _int(metrics.get("source_files")),
            "evidence_refs": _int(metrics.get("evidence_refs")),
            "ingestion_quality_pct": quality,
        },
        "severity_breakdown": dict(sorted(severity_counts.items())),
        "detector_breakdown": detector_breakdown,
        "threshold_guidance": threshold_guidance,
        "suppression_candidates": suppression_candidates,
        "coverage_gaps": gaps,
        "false_positive_risk": {
            "low_confidence_alerts": low_confidence,
            "single_evidence_alerts": single_evidence,
            "low_confidence_ratio_pct": fp_ratio,
            "provenance": "OBSERVED counts; ratio is INFERRED",
        },
        "next_steps": next_steps,
    }


def render_tuning_report(result: Dict[str, Any]) -> str:
    """Plain-text rendering of a tuning advisory."""
    lines: List[str] = []
    lines.append("CLUESTREAM PILOT TUNING ADVISORY")
    lines.append("=" * 40)
    lines.append(f"Scan             : {result.get('scan_id') or '-'}")
    lines.append(f"Analysis status  : {result.get('analysis_status') or '-'}")
    observed = result.get("observed") or {}
    lines.append("")
    lines.append("OBSERVED")
    for key in ("parsed_events", "alerts", "incidents", "attack_chains", "iocs",
                "source_files", "evidence_refs", "ingestion_quality_pct"):
        lines.append(f"  {key:<22}: {observed.get(key, 0)}")
    sev = result.get("severity_breakdown") or {}
    lines.append("  severity             : " + ", ".join(
        f"{k}={v}" for k, v in sorted(sev.items())
    ))

    lines.append("")
    lines.append("DETECTOR BREAKDOWN (OBSERVED)")
    for item in (result.get("detector_breakdown") or [])[:12]:
        lines.append(
            f"  {item['detector']:<24} count={item['count']:<4} "
            f"median_conf={item['median_confidence']:<5} "
            f"severity={item['severity_counts']}"
        )

    lines.append("")
    lines.append("THRESHOLD REVIEW (HYPOTHESIS / ADVISORY)")
    guidance = result.get("threshold_guidance") or []
    if not guidance:
        lines.append("  (no configurable detector thresholds observed)")
    for item in guidance:
        lines.append(f"  - {item['suggestion']}")

    lines.append("")
    lines.append("SUPPRESSION CANDIDATES (INFERRED / ADVISORY)")
    candidates = result.get("suppression_candidates") or []
    if not candidates:
        lines.append("  (none: no repeatedly low-confidence entity found)")
    for item in candidates[:10]:
        lines.append(f"  - {item['value']} ({item['field']}, {item['low_confidence_alert_count']} alerts)")

    lines.append("")
    lines.append("COVERAGE / DATA-QUALITY GAPS (OBSERVED)")
    gaps = result.get("coverage_gaps") or []
    if not gaps:
        lines.append("  (none reported)")
    for item in gaps[:10]:
        lines.append(f"  - [{item['type']}] {item['detail']}")

    fp = result.get("false_positive_risk") or {}
    lines.append("")
    lines.append("FALSE-POSITIVE RISK")
    lines.append(
        f"  low-confidence alerts : {fp.get('low_confidence_alerts', 0)} "
        f"({fp.get('low_confidence_ratio_pct', 0)}%)"
    )
    lines.append(f"  single-evidence alerts: {fp.get('single_evidence_alerts', 0)}")

    lines.append("")
    lines.append("NEXT STEPS")
    for index, step in enumerate(result.get("next_steps") or [], start=1):
        lines.append(f"  {index}. {step}")

    lines.append("")
    lines.append("PROVENANCE")
    lines.append(f"  {result.get('provenance_note', '')}")
    return "\n".join(lines) + "\n"
