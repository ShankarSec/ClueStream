"""Plain-text report writer."""
from __future__ import annotations

import textwrap

from typing import Dict, List

from ..core.constants import IOC_CATEGORIES, MITRE_PROVENANCE_NOTE, VERSION
from ..scoring import format_breakdown
from ._common import (_explain, _fmt_ts, _ingestion_summary, _ioc_summary_rows,
                      _ioc_total, _open_write, _pri_rank, _priority_counts, _sev_counts, _sev_rank,
                      _source_index, _suppression_note, _timeline_rows)
from .intelligence import (build_intelligence, render_appendix_txt,
                           render_intelligence_txt)
from .narrative import build_narrative, check_profile, save_narrative_profile
from .report_data import prepare_report_data, render_cognitive_txt, render_enhanced_txt


DIVIDER = "─" * 70


def _wrapped(prefix: str, text, width: int = 100) -> List[str]:
    """Label + text wrapped at `width` columns, continuation lines aligned under the text."""
    pad = " " * len(prefix)
    parts = textwrap.wrap(str(text), width=max(width - len(prefix), 30),
                          break_on_hyphens=False, break_long_words=False) or [""]
    return [prefix + parts[0]] + [pad + p for p in parts[1:]]


def _txt_header(result: Dict) -> str:
    summary = result.get("summary", {})
    ingestion = _ingestion_summary(result)
    risk = result.get("risk_score", {})
    lines = [
        "╔══════════════════════════════════════════════════════════════════════╗",
        "║" + f"CLUESTREAM {VERSION} — INVESTIGATION REPORT".center(70) + "║",
        "║" + "FROM RAW LOGS TO CLEAR EVIDENCE | OFFLINE INVESTIGATION".center(70) + "║",
        "╚══════════════════════════════════════════════════════════════════════╝",
        "",
        f"  Scan ID         : {result.get('scan_id', 'N/A')}",
        *_wrapped("  Input Source    : ", result.get("input_source", "N/A")),
        f"  Started         : {_fmt_ts(result.get('started_at'))}",
        f"  Completed       : {_fmt_ts(result.get('completed_at'))}",
        f"  Execution Time  : {summary.get('execution_time_secs', 0):.1f} seconds",
        "",
        f"  Files Processed : {ingestion['files_processed']}",
        f"  Events Parsed   : {ingestion['parsed_events']}",
        f"  Malformed       : {ingestion['malformed_events']}",
        f"  Ingestion Quality: {ingestion['ingestion_quality']:.1f}%",
        "",
        f"  Alerts          : {summary.get('alert_count', 0)}",
        f"  Incidents       : {summary.get('incident_count', 0)}",
        f"  IOCs            : {summary.get('ioc_count', 0)}",
        f"  MITRE Techniques: {summary.get('mitre_technique_count', 0)}",
        "",
        f"  Overall Risk    : {risk.get('classification', 'N/A')} ({risk.get('risk_score', 0)}/100)",
        "",
    ]
    return "\n".join(lines)


def save_text_report(result_dict: Dict, output_file: str, profile: str = "full") -> None:
    """Write professional plain-text investigation report.

    ``profile="narrative"`` writes the bounded, omission-accounted narrative view.
    """
    check_profile(profile)
    if profile == "narrative":
        save_narrative_profile(build_narrative(result_dict), output_file, "txt")
        return
    alerts    = result_dict.get("alerts", [])
    incidents = result_dict.get("incidents", [])
    iocs      = result_dict.get("iocs", {})
    chains    = result_dict.get("attack_chains", [])
    risk      = result_dict.get("risk_score", {})
    mitre     = result_dict.get("mitre_coverage", {})

    lines = [_txt_header(result_dict)]

    # ── Analyst-first intake: the whole incident on one page ────────────────
    intelligence = build_intelligence(result_dict)
    lines.append(render_intelligence_txt(intelligence))
    lines += ["", f"{'SUPPORTING DETAIL (bounded appendices; full values in JSON)':^70}", DIVIDER]

    # ── Executive Summary ───────────────────────────────────────────────────
    lines += ["", f"{'EXECUTIVE SUMMARY':^70}", DIVIDER]
    sev = _sev_counts(alerts)
    lines += [
        "  Alert Severity Breakdown:",
        f"    CRITICAL : {sev['CRITICAL']}",
        f"    HIGH     : {sev['HIGH']}",
        f"    MEDIUM   : {sev['MEDIUM']}",
        f"    LOW      : {sev['LOW']}",
        f"    INFO     : {sev['INFO']}",
        "",
    ]

    pri = _priority_counts(incidents)
    lines += [
        "  Incident Priority Breakdown:",
        f"    P1 (Critical)  : {pri['P1']}",
        f"    P2 (High)      : {pri['P2']}",
        f"    P3 (Medium)    : {pri['P3']}",
        f"    P4 (Low)       : {pri['P4']}",
        "",
    ]

    # ── Incidents ────────────────────────────────────────────────────────────
    lines += ["", f"{'INCIDENTS':^70}", DIVIDER]
    if incidents:
        for i, inc in enumerate(
            sorted(incidents, key=lambda x: (-_pri_rank(x.get("priority", "P4")),
                                              -_sev_rank(x.get("severity", "LOW"))))[:10],
            start=1,
        ):
            lines += [
                f"  [{i}] {inc.get('incident_id', 'N/A')} | {inc.get('priority', '')} | {inc.get('severity', '')}",
                f"      Title       : {inc.get('title', '')}",
                f"      First Seen  : {_fmt_ts(inc.get('first_seen'))}",
                f"      Last Seen   : {_fmt_ts(inc.get('last_seen'))}",
                f"      Alert Count : {inc.get('alert_count', 0)}",
                f"      Confidence  : {inc.get('confidence', 0):.0f}%",
                *_wrapped("      Source IPs  : ", ', '.join(inc.get('source_ips', [])) or 'N/A'),
                *_wrapped("      Users       : ", ', '.join(inc.get('affected_users', [])) or 'N/A'),
                *_wrapped("      Hosts       : ", ', '.join(inc.get('affected_hosts', [])) or 'N/A'),
                *_wrapped("      Description : ", inc.get('description', '')),
                "",
                "      Recommendations:",
            ]
            for rec in inc.get("recommendations", [])[:4]:
                lines.append(f"        • {rec}")
            lines.append("")
    else:
        lines.append("  No incidents detected.")

    # ── Alerts ───────────────────────────────────────────────────────────────
    lines += ["", f"{'ALERTS':^70}", DIVIDER]
    if alerts:
        sorted_alerts = sorted(alerts, key=lambda a: -_sev_rank(a.get("severity", "LOW")))
        for i, alert in enumerate(sorted_alerts[:25], start=1):
            mitre_info = alert.get("mitre_attack") or {}
            lines += [
                f"  [{i:03d}] {alert.get('alert_id', '')} | {alert.get('severity', '')} | {alert.get('alert_type', '')}",
                f"       Name        : {alert.get('name', '')}",
                f"       Confidence  : {alert.get('confidence', 0):.0f}%",
                f"       Timestamp   : {_fmt_ts(alert.get('timestamp'))}",
                f"       Source IP   : {alert.get('source_ip') or 'N/A'}",
                f"       Username    : {alert.get('username') or 'N/A'}",
                *_wrapped("       Description : ", alert.get('description', '')),
                *_wrapped("       Rationale   : ", alert.get('rationale', '')),
                f"       MITRE       : {mitre_info.get('id', 'N/A')} — {mitre_info.get('name', '')} ({mitre_info.get('tactic', '')})",
                f"       Evidence    : {alert.get('evidence_count', len(alert.get('evidence', [])))} record(s)",
                *_wrapped("       Why         : ", _explain(alert)),
                "",
            ]
        if len(alerts) > 25:
            lines.append(f"  ... {len(alerts) - 25} additional alerts in Appendix E and the JSON report.")
        note = _suppression_note(result_dict)
        if note:
            lines += ["", *_wrapped("  Note: ", note)]
    else:
        lines.append("  No alerts detected.")

    # ── Timeline ─────────────────────────────────────────────────────────────
    tl = _timeline_rows(result_dict, 30)
    if tl:
        lines += ["", f"{'TIMELINE (all sources)':^70}", DIVIDER]
        for r in tl:
            lines.append(f"  {_fmt_ts(r.get('timestamp')):<24} {str(r.get('severity', '')):<8} {str(r.get('alert_type', ''))[:28]:<28} "
                         f"{r.get('source_file', '')}:{r.get('line_number', '')}")

    # ── Attack Chain ─────────────────────────────────────────────────────────
    if chains:
        lines += ["", f"{'ATTACK CHAIN RECONSTRUCTION':^70}", DIVIDER]
        high = sum(1 for c in chains if c.get("observed_stages", 0) >= 2)
        single = sum(1 for c in chains if c.get("chain_type") == "single_stage_observation")
        lines.append(f"  Total chains: {len(chains)}  |  Multi-stage: {high}  |  "
                     f"Single-stage observations: {single}")
        lines.append("  Single-stage groups are isolated activity, not reconstructed multi-stage attacks.")
        lines.append("")
        for idx, chain in enumerate(chains[:5], start=1):
            if len(chains) > 1:
                lines.append(f"  ── Chain {idx}/{len(chains)} ──")
            lines += [
                f"  Chain ID   : {chain.get('chain_id', '')}",
            ]
            if chain.get("source_ips"):
                lines += _wrapped("  Source IPs : ", ', '.join(chain['source_ips']))
            if chain.get("usernames"):
                lines += _wrapped("  Users      : ", ', '.join(chain['usernames']))
            lines += [
                *_wrapped("  Summary    : ", chain.get('summary', '')),
                f"  Type       : {chain.get('chain_type', 'unknown')}",
                f"  Confidence : {chain.get('confidence', 0):.0f}% (chain; separate from stage confidence)",
                f"  Coverage   : {chain.get('observed_stages', 0)}/{chain.get('total_stages', 11)} stages ({chain.get('coverage_pct', 0):.0f}%)",
            ]
            breakdown = chain.get("confidence_breakdown") or {}
            if breakdown:
                lines += _wrapped("  Confidence basis: ", breakdown.get('basis', 'n/a'))
            coverage = chain.get("evidence_coverage") or {}
            if coverage:
                lines.append(f"  Evidence    : {coverage.get('distinct_events', 0)} distinct observations "
                             f"from {coverage.get('distinct_sources', 0)} source(s)")
            rels = chain.get("relationships") or []
            if rels:
                lines.append(f"  Relationships ({len(rels)}):")
                for rel in rels[:6]:
                    lines += _wrapped(f"    • {rel.get('from_alert','')} → {rel.get('to_alert','')}: ",
                                      rel.get("reason", ""))
                if len(rels) > 6:
                    lines.append(f"    ... {len(rels)-6} more in JSON")
            elif len(chain.get("stages", [])) and chain.get("observed_stages", 0) <= 1:
                lines.append("  Relationships: none — isolated single-stage observation")
            lines.append("")
            for stage in chain.get("stages", []):
                status = stage.get("status", "Unknown")
                status_sym = "✓" if status == "Observed" else "?" if status == "Suspected" else "○"
                lines.append(
                    f"  {status_sym} {stage['stage_name']:<30} [{status}] "
                    f"Confidence: {stage.get('confidence', 0):.0f}%"
                )
            lines.append("")

    # ── MITRE Coverage ───────────────────────────────────────────────────────
    heatmap = mitre.get("technique_heatmap", {})
    if heatmap:
        lines += ["", f"{'MITRE ATT&CK COVERAGE':^70}", DIVIDER]
        lines.append(f"  Unique Techniques : {mitre.get('unique_techniques', 0)}")
        lines.append(f"  Total Hits        : {mitre.get('total_hits', 0)}")
        lines.append("")
        for tid, entry in sorted(heatmap.items())[:10]:
            lines.append(
                f"  {tid:<12} {entry.get('name', ''):<45} "
                f"[{entry.get('tactic', '')}] × {entry.get('count', 0)}"
            )
        if len(heatmap) > 10:
            lines.append(f"  Top 10 techniques shown; all {len(heatmap)} mappings are in Appendix A.")
        lines.extend(textwrap.wrap(MITRE_PROVENANCE_NOTE, width=70, initial_indent="  ", subsequent_indent="  "))
        lines.append("")

    # ── IOC Intelligence ─────────────────────────────────────────────────────
    lines += ["", f"{'IOC INTELLIGENCE':^70}", DIVIDER]
    total_iocs = _ioc_total(iocs)
    lines.append(f"  Total Unique IOCs : {total_iocs}")
    lines.append("")
    for key, label in IOC_CATEGORIES:
        vals = iocs.get(key, [])
        if vals:
            lines.append(f"  {label} ({len(vals)}):")
            for v in vals[:10]:
                lines.append(f"    • {v}")
            if len(vals) > 10:
                lines.append(f"    ... {len(vals)-10} more")
            lines.append("")

    # AUD-REPORT-01: compact provenance. Long absolute paths and repeated
    # "value | confidence | path" rows used to bury the findings. Full paths,
    # raw values and line numbers remain in the JSON export and ioc_details.
    summary_rows = _ioc_summary_rows(result_dict)
    if summary_rows:
        lines += ["", f"{'IOC SUMMARY':^70}", DIVIDER]
        lines.append("  Compact view; complete source detail is retained in the JSON export.")
        lines.append("  #   entity                            type          conf   first seen   last seen   src obs")
        lines.append("  " + "-" * 96)
        for idx, r in enumerate(summary_rows, start=1):
            first = str(r["first_seen"])[:10]
            last = str(r["last_seen"])[:10]
            value = str(r["value"])
            tail = (f"{str(r['type']):<13} {str(r['confidence']):<6} "
                    f"{first:<11} {last:<11} {r['source_count']:>3} {r['observations']:>4}")
            head = f"  {idx:>2}  "
            if len(value) <= 32:
                lines.append(f"{head}{value:<34} {tail}")
            else:
                lines += _wrapped(head, value, width=100)
                lines.append(" " * len(head) + tail)
        total_shown = len(summary_rows)
        total_all = len((result_dict.get("iocs") or {}).get("ioc_details") or {})
        if total_all > total_shown:
            lines.append(f"  ... {total_all - total_shown} further entities in the JSON export")
        lines.append("")
        sources = _source_index(summary_rows)
        if sources:
            lines += ["", f"{'IOC PROVENANCE (compact)':^70}", DIVIDER]
            lines.append("  Source references (full paths retained in JSON):")
            for i, name in enumerate(sources, start=1):
                lines.append(f"    [{i}] {name}")
            if total_all > total_shown:
                lines.append("    (preview of sources used by the entities above)")
        lines.append("")
        lines.append("  Confidence shown is OBSERVATION confidence (extraction + scope), not a")
        lines.append("  maliciousness verdict. No offline reputation data was consulted.")

    # ── Risk Score ───────────────────────────────────────────────────────────
    lines += ["", f"{'RISK ASSESSMENT':^70}", DIVIDER]
    lines.append(format_breakdown(risk))

    # ── Investigation scope and input files ─────────────────────────────────
    ingestion = _ingestion_summary(result_dict)
    detail_files = ingestion.get("files", [])
    lines += ["", f"{'INVESTIGATION SCOPE & INPUT FILES':^70}", DIVIDER]
    lines += _wrapped("  Input source   : ", result_dict.get("input_source", "N/A"))
    lines.append(f"  Files processed: {ingestion['files_processed']}")
    lines.append(f"  Events parsed  : {ingestion['parsed_events']}")
    if detail_files:
        for f in detail_files[:20]:
            name = f.get("path", f.get("file", "N/A")) if isinstance(f, dict) else str(f)
            lines.append(f"    • {name}")
        if len(detail_files) > 20:
            lines.append(f"    ... {len(detail_files) - 20} more")
    else:
        lines.append("  No per-file ingestion detail available.")

    # ── Limitations ──────────────────────────────────────────────────────────
    lines += ["", f"{'LIMITATIONS':^70}", DIVIDER]
    for note in (
        "Rule-based heuristics produce leads, not proof of compromise or of successful exploitation.",
        "Sigma support is a subset (no aggregations or multi-event correlation); unsupported rules are reported.",
        "No GeoIP or external reputation data is used; infrastructure class is not maliciousness.",
        "Vendor-detected events are relayed from the log and inherit that product's accuracy.",
        "Binary .evtx input must be exported to JSON/XML/CSV before analysis.",
        "Analysis is offline; no network lookup, enrichment or automatic action was performed.",
    ):
        lines += _wrapped("  • ", note)

    # ── Cognitive Incident Story ────────────────────────────────────────────
    cog_txt = render_cognitive_txt(result_dict)
    if cog_txt:
        lines.append(cog_txt)

    # ── Enhanced evidence-first appendix (enhanced mode only) ───────────────
    prepared = prepare_report_data(result_dict)
    if prepared["has_enhanced"]:
        lines.append(render_enhanced_txt(prepared))

    # ── Appendices A–E: complete supporting detail ──────────────────────────
    lines.append(render_appendix_txt(intelligence))

    # ── Footer ───────────────────────────────────────────────────────────────
    lines += [
        "",
        DIVIDER,
        f"  Generated by CLUESTREAM {VERSION} | {_fmt_ts(result_dict.get('completed_at'))}",
        f"  Scan ID: {result_dict.get('scan_id', '')}",
        DIVIDER,
        "",
    ]

    with _open_write(output_file) as f:
        f.write("\n".join(lines))   
