"""Self-contained offline HTML report writer."""
from __future__ import annotations

import re
from html import escape
from .intelligence import (build_intelligence, render_appendix_html,
                           render_intelligence_html)
from .narrative import build_narrative, check_profile, save_narrative_profile
from .report_data import prepare_report_data, render_cognitive_html, render_enhanced_html
from typing import Dict

from ..core.constants import (IOC_CATEGORIES, MITRE_PROVENANCE_NOTE, PRIORITY_COLORS,
                              SEVERITY_COLORS, VERSION)
from ._common import (_explain, _suppression_note, _timeline_rows, _template, _fmt_ts,
                      _ingestion_summary, _ioc_provenance_rows, _ioc_total, _open_write,
                      _pri_rank, _priority_counts, _sev_counts, _sev_rank)


def _scale_font_sizes(html: str) -> str:
    """Convert fixed pixel font sizes (9-14px were unreadably small) to scalable rem units:
    rem = max((px * 1.1 + 2) / 16, 0.9), on top of an 18px root size (smallest text = 16px)."""
    def conv(m):
        px = float(m.group(1))
        return f"font-size:{max((px * 1.1 + 2) / 16, 0.9):.3f}rem"
    return re.sub(r"font-size:\s*(\d+(?:\.\d+)?)px", conv, html)


def save_html_report(result_dict: Dict, output_file: str, profile: str = "full") -> None:
    """Write self-contained interactive offline HTML report.

    ``profile="narrative"`` writes the bounded, progressive-disclosure narrative view.
    """
    check_profile(profile)
    if profile == "narrative":
        save_narrative_profile(build_narrative(result_dict), output_file, "html")
        return
    alerts    = result_dict.get("alerts", [])
    incidents = result_dict.get("incidents", [])
    iocs      = result_dict.get("iocs", {})
    chains    = result_dict.get("attack_chains", [])
    risk      = result_dict.get("risk_score", {})
    mitre     = result_dict.get("mitre_coverage", {})
    ing       = _ingestion_summary(result_dict)
    scan_id   = result_dict.get("scan_id", "N/A")
    sev       = _sev_counts(alerts)
    pri       = _priority_counts(incidents)
    _limits   = (result_dict.get("detection_metrics", {}) or {}).get("limits", {}) or {}
    _limit_note = (f'<p style="color:var(--muted);font-size:12px">Event limit reached '
                   f'({_limits.get("max_events", 0):,} events configured): analysis stopped at the cap; '
                   f'{result_dict.get("parsed_events", 0):,} events were analysed in this run.</p>'
                   ) if _limits.get("event_limit_reached") else ""
    _prepared = prepare_report_data(result_dict)
    _intel = build_intelligence(result_dict)
    _brief_html = render_intelligence_html(_intel)
    _appendix_html = render_appendix_html(_intel)
    # Include surrounding newlines only when a fragment exists so legacy output
    # stays byte-for-byte identical (no blank lines inserted for legacy runs).
    _enhanced_html = (render_enhanced_html(_prepared) + "\n\n") if _prepared["has_enhanced"] else ""

    def _triage_view() -> str:
        items = (result_dict.get("triage") or {}).get("items") or []
        if not items:
            return "<p>No incidents to triage.</p>"
        rows = "".join(
            f"<tr><td>{escape(str(t.get('name') or ''))}</td><td>{escape(str(t.get('band')))}</td><td>{escape(str(t.get('risk_score', 0)))}</td>"
            f"<td>{escape(str(t.get('severity')))}</td><td>{round(t.get('confidence') or 0)}%</td>"
            f"<td>{escape(', '.join(t.get('users') or []) or '-')}</td><td>{escape(', '.join(t.get('hosts') or []) or '-')}</td>"
            f"<td>{escape(', '.join(t.get('mitre') or []) or '-')}</td><td>{escape('; '.join(t.get('reasons') or []))}</td></tr>"
            for t in items)
        return ("<table><thead><tr><th>Incident</th><th>Band</th><th>Risk</th><th>Severity</th><th>Conf.</th><th>User</th><th>Host</th>"
                f"<th>MITRE</th><th>Why</th></tr></thead><tbody>{rows}</tbody></table>")

    def _pill(text: str, cls: str) -> str:
        colors = {
            "CRITICAL": "background:#552638;color:#ff9cad",
            "HIGH": "background:#553a25;color:#ffd09a",
            "MEDIUM": "background:#51451f;color:#ffe08b",
            "LOW": "background:#17463c;color:#9af0d2",
            "P1": "background:#552638;color:#ff9cad",
            "P2": "background:#553a25;color:#ffd09a",
            "P3": "background:#51451f;color:#ffe08b",
            "P4": "background:#17463c;color:#9af0d2",
        }
        style = colors.get(text, "background:#2b394c;color:#ccc")
        return f'<span style="display:inline-block;padding:3px 8px;border-radius:20px;font-size:11px;{style}">{escape(str(text))}</span>'

    def _alert_rows() -> str:
        rows = []
        for a in sorted(alerts, key=lambda x: -_sev_rank(x.get("severity", "LOW")))[:50]:
            mitre_info = a.get("mitre_attack") or {}
            rows.append(
                f"<tr>"
                f"<td>{_pill(a.get('severity','LOW'), a.get('severity','LOW'))}</td>"
                f"<td style='font-size:11px;color:#8ea2bc'>{escape(str(a.get('alert_id',''))[:16])}</td>"
                f"<td>{escape(str(a.get('name','') or a.get('alert_type','')))}"
                f"<details style='margin-top:4px'><summary style='cursor:pointer;color:#8ea2bc;font-size:11px'>Why this fired</summary>"
                f"<div style='font-size:11px;color:#b9c7da;max-width:520px;margin-top:4px'>{escape(_explain(a))}</div></details></td>"
                f"<td style='font-size:11px'>{escape(str(a.get('source_ip') or '—'))}</td>"
                f"<td style='font-size:11px'>{escape(str(a.get('username') or '—'))}</td>"
                f"<td style='font-size:11px'>{a.get('confidence',0):.0f}%</td>"
                f"<td style='font-size:11px;color:#8ea2bc'>{escape(str(mitre_info.get('id','—')))}</td>"
                f"<td style='font-size:11px;color:#8ea2bc'>{escape(_fmt_ts(a.get('timestamp')))}</td>"
                f"</tr>"
            )
        return "".join(rows)

    def _timeline_table() -> str:
        rows = _timeline_rows(result_dict, 30)
        if not rows:
            return ""
        body = "".join(
            f"<tr><td style='font-size:11px'>{escape(_fmt_ts(r.get('timestamp')))}</td><td>{_pill(r.get('severity','LOW'), r.get('severity','LOW'))}</td>"
            f"<td style='font-size:11px'>{escape(str(r.get('alert_type','')))}</td>"
            f"<td style='font-size:11px;color:#8ea2bc'>{escape(str(r.get('source_file','')))}:{escape(str(r.get('line_number','')))}</td>"
            f"<td style='font-size:11px'>{escape(str(r.get('source_ip') or r.get('username') or '—'))}</td></tr>" for r in rows)
        return ("<h3 style='margin-top:24px'>Timeline (all sources)</h3><div class='tablewrap'><table><thead><tr><th>Time</th><th>Severity</th>"
                "<th>Alert</th><th>Source</th><th>Entity</th></tr></thead><tbody>" + body + "</tbody></table></div>")

    def _suppression_html() -> str:
        note = _suppression_note(result_dict)
        return f"<p style='color:var(--muted);font-size:12px'>{escape(note)}</p>" if note else ""

    def _incident_cards() -> str:
        cards = []
        for inc in sorted(incidents, key=lambda x: (-_pri_rank(x.get("priority","P4")),
                                                     -_sev_rank(x.get("severity","LOW"))))[:10]:
            techs = ", ".join(
                t.get("id", "") for t in inc.get("mitre_techniques", [])[:5]
            ) or "—"
            recs = "".join(
                f"<li>{escape(str(r))}</li>"
                for r in inc.get("recommendations", [])[:3]
            )
            cards.append(
                f'<div style="border:1px solid #263750;border-left:4px solid '
                f'{PRIORITY_COLORS.get(inc.get("priority","P4"),"#747d8c")};'
                f'background:#111d30;padding:16px;border-radius:11px;margin:10px 0">'
                f'<div style="display:flex;justify-content:space-between;align-items:center">'
                f'<div style="font-weight:700;font-size:14px">{escape(str(inc.get("title",""))[:80])}</div>'
                f'<div>{_pill(inc.get("priority","P4"), inc.get("priority","P4"))} '
                f'{_pill(inc.get("severity","LOW"), inc.get("severity","LOW"))}</div>'
                f'</div>'
                f'<div style="color:#8ea2bc;font-size:12px;margin:6px 0">'
                f'ID: {escape(str(inc.get("incident_id","")))} | '
                f'Alerts: {inc.get("alert_count",0)} | '
                f'Confidence: {inc.get("confidence",0):.0f}% | '
                f'First: {escape(_fmt_ts(inc.get("first_seen")))} | '
                f'Last: {escape(_fmt_ts(inc.get("last_seen")))}'
                f'</div>'
                f'<div style="color:#8ea2bc;font-size:12px">'
                f'IPs: {escape(", ".join(inc.get("source_ips",[])[:3]) or "—")} | '
                f'Users: {escape(", ".join(inc.get("affected_users",[])[:3]) or "—")} | '
                f'MITRE: {escape(techs)}'
                f'</div>'
                f'<div style="color:#dce7f4;font-size:12px;margin-top:8px">'
                f'{escape(str(inc.get("description",""))[:300])}'
                f'</div>'
                + (f'<ul style="color:#8ea2bc;font-size:11px;margin:8px 0">{recs}</ul>' if recs else '')
                + '</div>'
            )
        return "".join(cards) or '<p style="color:#8ea2bc">No incidents detected.</p>'

    def _chain_view() -> str:
        if not chains:
            return '<p style="color:#8ea2bc">No attack chain data available.</p>'
        parts = []
        for idx, chain in enumerate(chains, start=1):
            if len(chains) > 1:
                parts.append(
                    f'<h3 style="color:#dce7f4;font-size:14px;margin-top:20px">'
                    f'Chain {idx}/{len(chains)} — '
                    f'<span style="color:#53e0e8;font-family:monospace">{escape(chain.get("chain_id",""))}</span></h3>'
                )
            if chain.get("source_ips"):
                parts.append(
                    f'<div style="color:#53e0e8;font-size:11px;margin-bottom:8px;font-family:monospace">'
                    f'IPs: {escape(", ".join(chain["source_ips"]))}'
                    + (f' | Users: {escape(", ".join(chain["usernames"]))}' if chain.get("usernames") else "")
                    + (f' | Hosts: {escape(", ".join(chain["hosts"]))}' if chain.get("hosts") else "")
                    + '</div>'
                )
            parts.append(
                f'<div style="color:#8ea2bc;margin-bottom:12px;font-size:12px">'
                f'{escape(chain.get("summary",""))} '
                f'| Confidence: {chain.get("confidence",0):.0f}% | '
                f'Coverage: {chain.get("observed_stages",0)}/{chain.get("total_stages",11)} stages ({chain.get("coverage_pct",0):.0f}%)'
                f'</div>'
            )
            stage_html = []
            for stage in chain.get("stages", []):
                status = stage.get("status", "Unknown")
                if status == "Observed":
                    color = "#53e0e8"
                    bg = "#0d2a2d"
                elif status == "Suspected":
                    color = "#f4bd62"
                    bg = "#2a2010"
                else:
                    color = "#747d8c"
                    bg = "#0f1a26"
                stage_html.append(
                    f'<div style="border:1px solid {color};background:{bg};'
                    f'padding:10px 14px;border-radius:8px;min-width:120px;text-align:center">'
                    f'<div style="color:{color};font-weight:700;font-size:12px">'
                    f'{escape(stage["stage_name"])}</div>'
                    f'<div style="color:#8ea2bc;font-size:10px;margin-top:4px">{escape(str(status))}</div>'
                    + (f'<div style="color:#8ea2bc;font-size:10px">{stage["confidence"]:.0f}% conf</div>'
                       if status == "Observed" else "")
                    + '</div>'
                )
            parts.append(
                '<div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px">'
                + "".join(stage_html)
                + '</div>'
            )
        return "".join(parts)

    def _ioc_tables() -> str:
        sections = []
        for key, label in IOC_CATEGORIES:
            vals = iocs.get(key, [])
            if not vals:
                continue
            rows = "".join(
                f"<tr><td style='font-size:12px;font-family:monospace'>{escape(str(v))}</td></tr>"
                for v in vals[:10]
            )
            sections.append(
                f'<div style="margin-bottom:20px">'
                f'<h4 style="color:#53e0e8;font-size:13px;margin-bottom:8px">'
                f'{escape(label)} ({len(vals)})</h4>'
                f'<div style="overflow:auto;border:1px solid #263750;border-radius:8px">'
                f'<table style="width:100%;border-collapse:collapse">'
                f'<tbody>{rows}</tbody>'
                f'</table></div>'
                + (f'<p style="color:#8ea2bc;font-size:11px">... {len(vals)-10} more (all IOCs in Appendix B)</p>'
                   if len(vals) > 10 else '')
                + '</div>'
            )
        return "".join(sections) or '<p style="color:#8ea2bc">No IOCs extracted.</p>'

    def _ioc_provenance_table() -> str:
        rows = _ioc_provenance_rows(result_dict)
        if not rows:
            return ""
        body = "".join(
            "<tr>"
            f"<td style='font-size:11px;font-family:monospace'>{escape(str(r['value']))}</td>"
            f"<td style='font-size:11px'>{escape(str(r['confidence']))}</td>"
            f"<td style='font-size:11px;color:#8ea2bc'>{escape(str(r['source_file']))}</td>"
            f"<td style='font-size:11px;color:#8ea2bc'>{escape(str(r['first_seen']))}</td>"
            f"<td style='font-size:11px;color:#8ea2bc'>{escape(str(r['last_seen']))}</td>"
            "</tr>"
            for r in rows
        )
        return (
            "<h4 style='color:#53e0e8;font-size:13px;margin:20px 0 8px'>IOC provenance</h4>"
            "<div class='tablewrap'><table><thead><tr>"
            "<th>Value</th><th>Confidence</th><th>Source file</th><th>First seen</th><th>Last seen</th>"
            "</tr></thead><tbody>" + body + "</tbody></table></div>"
        )

    def _risk_gauge() -> str:
        """Compact labelled risk bar — no decorative gauge."""
        score = max(0, min(100, float(risk.get("risk_score", 0) or 0)))
        cls = risk.get("classification", "LOW")
        color = SEVERITY_COLORS.get(cls, "#747d8c")
        breakdown_html = "".join(
            f'<div style="display:flex;justify-content:space-between;margin:4px 0">'
            f'<span style="color:var(--muted);font-size:12px">{escape(str(label))}</span>'
            f'<span style="font-size:12px">{data["points"]:.1f}/{data["max"]}</span>'
            f'</div>'
            for label, data in risk.get("breakdown", {}).items()
        )
        bar_width = int(score)
        return (
            f'<div>'
            f'<div style="font-weight:700;color:{color};margin-bottom:10px">{escape(str(cls))} RISK — {score:.1f}/100</div>'
            f'<div class="bar" style="height:9px;border:1px solid var(--line);border-radius:5px;overflow:hidden">'
            f'<div style="width:{bar_width}%;height:100%;background:{color}"></div></div>'
            f'{breakdown_html}'
            f'</div>'
        )

    def _mitre_heatmap() -> str:
        heatmap = mitre.get("technique_heatmap", {})
        if not heatmap:
            return '<p style="color:#8ea2bc">No MITRE techniques detected.</p>'
        rows = []
        for tid, entry in sorted(heatmap.items())[:10]:
            sev_color = SEVERITY_COLORS.get(entry.get("max_severity", "LOW"), "#7bed9f")
            rows.append(
                f'<tr>'
                f'<td style="font-family:monospace;font-size:12px;color:#53e0e8">'
                f'<a href="https://attack.mitre.org/techniques/{escape(str(tid).replace(".", "/"), quote=True)}/" '
                f'style="color:#53e0e8;text-decoration:none" target="_blank">{escape(tid, quote=True)}</a></td>'
                f'<td style="font-size:12px">{escape(entry.get("name",""))}</td>'
                f'<td style="font-size:12px;color:#8ea2bc">{escape(entry.get("tactic",""))}</td>'
                f'<td style="text-align:center">'
                f'<span style="background:{sev_color}22;color:{sev_color};'
                f'padding:2px 8px;border-radius:12px;font-size:11px">'
                f'{escape(str(entry.get("max_severity","LOW")))}</span></td>'
                f'<td style="text-align:right;color:#8ea2bc;font-size:12px">'
                f'×{entry.get("count",0)}</td>'
                f'</tr>'
            )
        return (
            '<table style="width:100%;border-collapse:collapse">'
            '<thead><tr>'
            '<th style="text-align:left;padding:10px;color:#8ea2bc;font-size:11px;text-transform:uppercase;border-bottom:1px solid #263750">Technique</th>'
            '<th style="text-align:left;padding:10px;color:#8ea2bc;font-size:11px;text-transform:uppercase;border-bottom:1px solid #263750">Name</th>'
            '<th style="text-align:left;padding:10px;color:#8ea2bc;font-size:11px;text-transform:uppercase;border-bottom:1px solid #263750">Tactic</th>'
            '<th style="text-align:center;padding:10px;color:#8ea2bc;font-size:11px;text-transform:uppercase;border-bottom:1px solid #263750">Severity</th>'
            '<th style="text-align:right;padding:10px;color:#8ea2bc;font-size:11px;text-transform:uppercase;border-bottom:1px solid #263750">Hits</th>'
            '</tr></thead>'
            '<tbody>' + "".join(rows) + '</tbody>'
            '</table>' + (f'<p style="color:#8ea2bc;font-size:11px">Top 10 of {len(heatmap)} '
                          'techniques; complete mapping in Appendix A.</p>' if len(heatmap) > 10 else '')
        )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CLUESTREAM {VERSION} — {escape(scan_id)}</title>
<style>{_template("html_report.css")}</style>
</head>
<body>
<div class="shell">
<nav class="side">
  <div class="logo">&gt;&gt; CLUESTREAM</div>
  <div class="tag">{VERSION} · OFFLINE INVESTIGATION</div>
  <a class="nav active" onclick=\"show('brief',this)\">Executive Brief</a>
  <a class="nav" onclick=\"show('overview',this)\">Overview</a>
  <a class="nav" onclick=\"show('alerts',this)\">Alerts ({len(alerts)})</a>
  <a class="nav" onclick=\"show('incidents',this)\">Incidents ({len(incidents)})</a>
  <a class="nav" onclick=\"show('triage',this)\">Triage</a>
  <a class="nav" onclick=\"show('chains',this)\">Attack Chains</a>
  <a class="nav" onclick=\"show('mitre',this)\">MITRE ATT&amp;CK</a>
  <a class="nav" onclick=\"show('ioc',this)\">IOC Intelligence</a>
  <a class="nav" onclick=\"show('risk',this)\">Risk Assessment</a>
  <a class="nav" onclick=\"show('appendix',this)\">Appendices</a>
  <div class="sidefoot">
    CLUESTREAM {VERSION}<br>
    Scan: {escape(scan_id)}<br>
    Offline Mode
  </div>
</nav>
<main class="main">

<!-- ANALYST-FIRST BRIEF (opens by default) -->
{_brief_html}

<!-- OVERVIEW -->
<div id="sec-overview" class="section">
  <div class="eyebrow">Security Operations Platform</div>
  <h2>Investigation Overview</h2>
  <p style="color:var(--muted);margin-bottom:20px">Scan: {escape(scan_id)} | {escape(_fmt_ts(result_dict.get('completed_at')))}</p>

  <div class="metrics">
    <div class="metric">
      <small>Alerts Detected</small>
      <strong style="color:var(--red)">{len(alerts)}</strong>
    </div>
    <div class="metric">
      <small>Incidents</small>
      <strong style="color:var(--amber)">{len(incidents)}</strong>
    </div>
    <div class="metric">
      <small>IOCs Extracted</small>
      <strong style="color:var(--cyan)">{_ioc_total(iocs)}</strong>
    </div>
    <div class="metric">
      <small>MITRE Techniques</small>
      <strong style="color:var(--violet)">{mitre.get('unique_techniques',0)}</strong>
    </div>
  </div>

  <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:20px">
    <div class="card">
      <div style="font-size:13px;font-weight:700;margin-bottom:14px;color:var(--cyan)">Alert Severity</div>
      {''.join(f'<div style="display:flex;justify-content:space-between;align-items:center;margin:6px 0"><span style="color:var(--muted);font-size:12px">{s}</span><span style="font-size:12px;font-weight:700;color:{SEVERITY_COLORS.get(s,"#747d8c")}">{sev[s]}</span></div>' for s in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"])}
    </div>
    <div class="card">
      <div style="font-size:13px;font-weight:700;margin-bottom:14px;color:var(--cyan)">Incident Priority</div>
      {''.join(f'<div style="display:flex;justify-content:space-between;align-items:center;margin:6px 0"><span style="color:var(--muted);font-size:12px">{p}</span><span style="font-size:12px;font-weight:700;color:{PRIORITY_COLORS.get(p,"#747d8c")}">{pri[p]}</span></div>' for p in ["P1","P2","P3","P4"])}
    </div>
  </div>

  <div class="card">
    <div style="font-size:13px;font-weight:700;margin-bottom:16px;color:var(--cyan)">Overall Risk</div>
    {_risk_gauge()}
  </div>

  <div class="card">
    <div style="font-size:13px;font-weight:700;margin-bottom:12px;color:var(--cyan)">Ingestion Summary</div>
    <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:10px">
      {''.join(f'<div style="text-align:center"><div style="font-size:11px;color:var(--muted)">{k}</div><div style="font-size:18px;font-weight:700">{v}</div></div>' for k,v in [("Files",ing["files_processed"]),("Events",ing["parsed_events"]),("Malformed",ing["malformed_events"]),("Quality",f"{ing['ingestion_quality']:.1f}%")])}
    </div>
  </div>

  <div class="card">
    <div style="font-size:13px;font-weight:700;margin-bottom:12px;color:var(--cyan)">Investigation Limitations</div>
    <p style="color:var(--muted);font-size:12px">{escape(str(result_dict.get("summary",{}).get("analysis_status","")))} — all analysis is offline; no external threat feeds or enrichment were contacted.</p>
    {_suppression_html()}
    {_limit_note}
  </div>
</div>

<!-- ALERTS -->
<div id="sec-alerts" class="section">
  <div class="sectionhead">
    <h3>Alerts ({len(alerts)})</h3>
    <span style="color:var(--muted);font-size:12px">Showing top 50 by severity (bounded appendix / full values in JSON)</span>
  </div>
  <input type="text" id="alert-search" placeholder="Search alerts..." oninput="filterTable('alert-table','alert-search')">
  <div class="tablewrap">
    <table id="alert-table">
    <thead><tr>
      <th>Severity</th><th>ID</th><th>Name</th><th>Source IP</th>
      <th>Username</th><th>Confidence</th><th>MITRE</th><th>Timestamp</th>
    </tr></thead>
    <tbody>{_alert_rows()}</tbody>
    </table>
  </div>
  {_suppression_html()}
  {_timeline_table()}
</div>

<!-- INCIDENTS -->
<div id="sec-incidents" class="section">
  <div class="sectionhead"><h3>Incidents ({len(incidents)})</h3></div>
  {_incident_cards()}
</div>

<!-- TRIAGE -->
<div id="sec-triage" class="section">
  <div class="sectionhead"><h3>Triage Results</h3></div>
  <div class="card">{_triage_view()}</div>
</div>

<!-- ATTACK CHAINS -->
<div id="sec-chains" class="section">
  <div class="sectionhead"><h3>Attack Chain Reconstruction</h3></div>
  <div class="card">{_chain_view()}</div>
</div>

<!-- MITRE -->
<div id="sec-mitre" class="section">
  <div class="sectionhead">
    <h3>MITRE ATT&amp;CK — {mitre.get('unique_techniques',0)} Techniques</h3>
  </div>
  <div class="tablewrap">{_mitre_heatmap()}</div>
  <p style="color:#8ea2bc;font-size:0.9rem">{escape(MITRE_PROVENANCE_NOTE)}</p>
</div>

<!-- IOC INTELLIGENCE -->
<div id="sec-ioc" class="section">
  <div class="sectionhead">
    <h3>IOC Intelligence — {_ioc_total(iocs)} Unique IOCs</h3>
  </div>
  {_ioc_tables()}
  {_ioc_provenance_table()}
</div>

<!-- RISK -->
<div id="sec-risk" class="section">
  <div class="sectionhead"><h3>Risk Assessment</h3></div>
  <div class="card">{_risk_gauge()}</div>
  <div class="card">
    <div style="font-size:13px;font-weight:700;margin-bottom:12px;color:var(--cyan)">Scoring Explanation</div>
    <p style="color:var(--muted);font-size:13px">{escape(str(risk.get('explanation','')))}</p>
  </div>
</div>

{_appendix_html}{_enhanced_html}{render_cognitive_html(result_dict)}</main>
</div>
<script>
function show(id,el){{
  document.querySelectorAll('.section').forEach(s=>s.classList.remove('active'));
  document.querySelectorAll('.nav').forEach(n=>n.classList.remove('active'));
  document.getElementById('sec-'+id).classList.add('active');
  if(el){{el.classList.add('active');}}
}}
function filterTable(tableId,inputId){{
  var filter=document.getElementById(inputId).value.toLowerCase();
  document.querySelectorAll('#'+tableId+' tbody tr').forEach(function(row){{
    row.style.display=row.textContent.toLowerCase().includes(filter)?'':'none';
  }});
}}
</script>
</body>
</html>"""

    html = _scale_font_sizes(html)
    with _open_write(output_file) as f:
        f.write(html)   
