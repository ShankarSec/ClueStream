"""
CLUESTREAM — Analysis Pipeline Orchestrator
Runs all stages and returns a canonical AnalysisResult.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .core.constants import VERSION
from .core.models import AnalysisResult
from . import correlation_cache
from . import investigation_identity
from .investigation_context import build_investigation_context
from .investigation_relationships import build_relationships
from .risk_intelligence import assess_investigation
from .asset_intel import build_asset_intelligence
from .attack_story import build_attack_story
from .cognitive_engine import build_cognitive_investigation
from .identity_store import (ensure_identity_root, record_lifecycle_event,
                             remove_spool_tree as remove_identity_tree)
from .evidence import build_evidence_workspace, hash_file
from .event_store import SpillableEventBuffer
from .ingestion import FileStats, IngestionStats, LogParser, discover_files
from .engine import run_all_detections
from .correlation import correlate_incidents
from .attack_chain import reconstruct_attack_chains
from .ioc import extract_iocs
from .watchlist import build_watchlist, apply_watchlist
from .scoring import calculate_risk_score
from .mitre import build_mitre_coverage
from .dedup import deduplicate_alerts, deduplicate_alerts_enhanced
from .explain import build_timeline, explain_alert
from .suppression import apply_suppression
from .config import load_config
from .sigma import bundled_rules_dir, load_rules, rule_categories, run_sigma
from .analytics import build_analytics
from .triage import triage_incidents


def _assessment_status(result: "AnalysisResult") -> str:
    """AUD-RISK-01: classify how complete the analysis actually was.

    This is deliberately independent of the numeric risk score: an input that
    produced no events cannot be declared LOW risk, and a partially parsed
    input must not be presented as a complete clean bill of health.
    """
    if result.files_processed == 0:
        return "UNSUPPORTED INPUT"
    per_file = (result.ingestion_detail or {}).get("per_file", []) or []
    failed = sum(1 for f in per_file if not f.get("ok", True))
    if result.parsed_events == 0 or (per_file and failed == len(per_file)):
        return "NOT ASSESSABLE"
    malformed = sum(int(f.get("malformed", 0) or 0) for f in per_file)
    unrecognized = sum(int(f.get("unrecognized", 0) or 0) for f in per_file)
    truncated = sum(int(f.get("truncated", 0) or 0) for f in per_file)
    limited = any(f.get("limit_reached") or f.get("skipped_by_limit") for f in per_file)
    if malformed or unrecognized or truncated or limited or result.parse_failures:
        return "PARTIAL ANALYSIS"
    return "SUCCESSFUL ANALYSIS"


def _scan_id() -> str:
    """Unique scan identifier (timestamp + random suffix). Re-exported hash_file lives in evidence.py."""
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S") + "_" + secrets.token_hex(3)


def build_evidence_manifest(files: List[str], observed_at: str) -> Dict[str, Any]:
    """Record a verifiable SHA-256 manifest for the original evidence files.

    Each entry keeps the original filename (basename only, no absolute user paths)
    so a report can be linked back to source evidence without leaking local paths.
    """
    entries = []
    for fp in files:
        try:
            size = os.path.getsize(fp)
            digest = hash_file(fp)
            status = "hashed"
            error = ""
        except OSError as exc:
            size, digest, status = 0, "", "unavailable"
            error = str(exc)[:200]
        entries.append({
            "filename": Path(fp).name,
            "size_bytes": size,
            "sha256": digest,
            "status": status,
            "error": error,
            "observed_at": observed_at,
        })
    return {
        "algorithm": "sha256",
        "application_version": VERSION,
        "parser_version": VERSION,
        "rule_source": "bundled Sigma rules + built-in heuristics",
        "generated_at": observed_at,
        "verified": False,
        "verification_note": "hashes recorded at ingestion; not re-verified in this run",
        "files": entries,
    }


def _build_entity_graph(alerts: List[Dict], incidents: List[Dict]) -> Dict[str, Any]:
    """Build a lightweight entity graph (nodes + edges) from alerts."""
    nodes: Dict[str, Dict] = {}
    edges: List[Dict] = []

    def _node(ntype: str, nid: str, label: str = "") -> Optional[str]:
        if not nid:
            return None
        key = f"{ntype}:{nid}"
        if key not in nodes:
            nodes[key] = {"id": key, "type": ntype, "label": label or nid}
        return key

    for alert in alerts:
        src = alert.get("source_ip")
        dst = alert.get("dest_ip")
        usr = alert.get("username") or alert.get("successful_username")
        host = alert.get("hostname")

        src_key = _node("ip", src) if src else None
        dst_key = _node("ip", dst) if dst else None
        usr_key = _node("user", usr) if usr else None
        host_key = _node("host", host) if host else None

        # Edges
        if src_key and dst_key:
            edges.append({"from": src_key, "to": dst_key,
                          "label": alert.get("alert_type", "")})
        if src_key and usr_key:
            edges.append({"from": src_key, "to": usr_key,
                          "label": "auth"})
        if usr_key and host_key:
            edges.append({"from": usr_key, "to": host_key,
                          "label": "access"})
        if host_key and dst_key:
            edges.append({"from": host_key, "to": dst_key,
                          "label": "network"})

    return {"nodes": list(nodes.values()), "edges": edges}


def run_analysis(
    input_path: str,
    *,
    scan_id: Optional[str] = None,
    recursive: bool = True,
    window_minutes: Optional[int] = None,
    dedup: bool = True,
    progress_cb: Optional[Callable] = None,
    config: Optional[Dict[str, Any]] = None,
) -> AnalysisResult:
    """Full analysis pipeline. Returns canonical AnalysisResult.

    Stages:
      1.  Discovery
      2.  Ingestion
      3.  Detection (+ Sigma)
      3b. Suppression
      4.  Deduplication
      5.  IOC Extraction
      6.  Correlation
      7.  Attack Chain Reconstruction
      8.  Triage
      9.  MITRE Coverage
      10. Risk Scoring (uses chains + iocs + assets)
      11. Entity Graph
      12. Finalise (explanations, timeline, analytics)
    """
    t_start = time.time()
    correlation_cache.clear()   # Phase 3: bounded caches never carry state across runs
    if config is None:
        config = load_config()
    config, owned_identity = ensure_identity_root(
        config, component="pipeline", run_id=scan_id or "library")
    if owned_identity is not None:
        record_lifecycle_event(owned_identity, "pipeline_owned", run_id=scan_id or "library")
    investigation_cfg = config.get("investigation") or {}
    enrichment_token = investigation_identity.set_enrichment_enabled(
        str(investigation_cfg.get("mode", "legacy")).lower() == "enhanced"
        and bool(investigation_cfg.get("include_enrichments", False))
    )
    sid = scan_id or _scan_id()
    started_at = datetime.now(timezone.utc).isoformat()

    result = AnalysisResult(
        scan_id=sid,
        started_at=started_at,
        input_source=str(input_path),
        mode="Offline Analysis",
    )

    # ── 1. Discovery ─────────────────────────────────────────────────────────
    p = Path(input_path)
    if p.is_file():
        files = [str(p)]
    else:
        files = discover_files(str(p), recursive=recursive)

    result.files_discovered = len(files)

    # ── 1b. Evidence integrity (Stage 2) ─────────────────────────────────────
    # Hash the ORIGINAL input files before any parsing. All reports inherit these
    # hashes through AnalysisResult.to_dict(), giving every finding a verifiable
    # reference back to source evidence.
    result.evidence = build_evidence_manifest(files, started_at)

    # Surface duplicate or nested inputs so two captures of one session are not
    # mistaken for independent evidence. This adds a key only; it never mutates inputs.
    from .input_relationships import detect_input_relationships
    result.detection_metrics["input_relationships"] = detect_input_relationships(
        files, result.evidence
    )

    # ── 2. Ingestion ──────────────────────────────────────────────────────────
    processing = config.get("processing") or {}
    mode = str(processing.get("mode", "auto")).lower()
    threshold = max(1, int(processing.get("spill_threshold_events", 200000)))
    if mode == "always":
        threshold = 1
    elif mode == "never":
        threshold = 1_000_000_000
    events_dicts = SpillableEventBuffer(
        threshold=threshold,
        batch_size=max(1, int(processing.get("batch_size", 5000))),
        max_spool_mb=max(0, int(processing.get("max_spool_mb", 0))),
        spool_dir=processing.get("spool_dir") or None,
    )
    max_events = int(config.get("max_events", 1_000_000))
    max_total_bytes = max(0, int(processing.get("max_decompressed_total_mb", 0))) * 1024 * 1024
    agg = IngestionStats()
    parser = LogParser(
        default_year=config.get("default_year", "auto"),
        max_line_length=config.get("max_line_length", 8192),
        max_input_mb=config.get("max_decompressed_mb", 256),
    )
    run_bytes = 0
    try:
        for idx, fp in enumerate(files, start=1):
            remaining = max_events - len(events_dicts)
            if max_total_bytes and run_bytes >= max_total_bytes:
                fstats = FileStats(
                    path=fp, ok=True, limit_reached=True, skipped_by_limit=True,
                    note="run-level decompressed byte budget exhausted; file not parsed",
                )
            elif remaining <= 0:
                fstats = FileStats(
                    path=fp, ok=True,
                    limit_reached=True,
                    skipped_by_limit=True,
                    note=f"event limit ({max_events}) reached; file not parsed",
                )
            else:
                # LogParser compares max_events against len(sink), which is the
                # ABSOLUTE run-level count. Pass the configured ceiling, not the
                # remaining budget: passing the remainder made the parser stop as
                # soon as the shared sink reached (cap - consumed_by_previous_files),
                # skipping every later file long before the real cap was used.
                _events, fstats = parser.parse_file(fp, max_events=max_events, sink=events_dicts)
            agg.files.append(fstats)
            run_bytes += fstats.bytes_read
            if progress_cb:
                progress_cb("INGEST", idx, len(files), fp, fstats)

        # Counts are per-outcome, not "all discovered files". A file skipped by
        # the event budget was never parsed and must not be reported as processed.
        result.files_processed    = sum(1 for f in agg.files if f.ok and not f.skipped_by_limit)
        result.files_skipped      = sum(1 for f in agg.files if f.skipped_by_limit)
        result.files_failed       = sum(1 for f in agg.files if not f.ok)
        result.total_events       = agg.total_lines
        result.parsed_events      = agg.total_parsed
        result.malformed_events   = agg.total_malformed
        result.parse_failures     = agg.total_unrecognized
        result.ingestion_quality  = agg.quality_pct
        result.ingestion_detail   = agg.to_dict()

        # ── 3. Detection ──────────────────────────────────────────────────────────
        if progress_cb:
            progress_cb("DETECT", 0, 1, "Running detection engine", None)

        raw_alerts = run_all_detections(
            events_dicts,
            window_minutes=window_minutes,
            detection=config.get("detection"),
        )

        # Sigma rules
        sigma_info: Dict[str, Any] = {
            "enabled": False, "rules_loaded": 0, "alerts": 0, "issues": [],
        }
        sigma_cfg = config.get("sigma", {})
        if sigma_cfg.get("enabled", True):
            sources = (
                ([bundled_rules_dir()] if sigma_cfg.get("include_bundled", True) else [])
                + list(sigma_cfg.get("rules", []))
            )
            rules, issues = load_rules(sources)
            sigma_alerts = run_sigma(
                events_dicts, rules,
                max_evidence=int(sigma_cfg.get("max_evidence", 25)),
                identity_dir=investigation_cfg.get("identity_dir"),
                identity_limits=investigation_cfg,
            )
            raw_alerts.extend(sigma_alerts)

            cat_counts: Dict[str, int] = {}
            hit_counts: Dict[str, int] = {}
            for a in sigma_alerts:
                rid = str((a.get("sigma") or {}).get("rule_id"))
                hit_counts[rid] = hit_counts.get(rid, 0) + max(int(a.get("evidence_count", 1)), 1)
            for rl in rules:
                for c in rule_categories(rl):
                    cat_counts[c] = cat_counts.get(c, 0) + 1

            by_id = {rl.rule_id: rl for rl in rules}
            top_rules = [
                {
                    "rule_id": rid,
                    "title": by_id[rid].title if rid in by_id else str(rid),
                    "level": by_id[rid].level if rid in by_id else "",
                    "hits": n,
                }
                for rid, n in sorted(hit_counts.items(), key=lambda kv: -kv[1])[:10]
            ]
            sigma_info = {
                "enabled": True,
                "rules_loaded": len(rules),
                "alerts": len(sigma_alerts),
                "issues": [str(i) for i in issues],
                "categories": cat_counts,
                "top_rules": top_rules,
                "rules_triggered": len(hit_counts),
                "hit_rate_pct": round(100.0 * len(hit_counts) / len(rules), 1) if rules else 0.0,
            }

        # ── 3b. Suppression (allowlist, reported not silent) ─────────────────────
        raw_alerts, suppression_info = apply_suppression(raw_alerts, config)

        # ── 4. Deduplication ──────────────────────────────────────────────────────
        dedup_window = int(config.get("dedup", {}).get("window_minutes", 5))
        if dedup:
            if str(investigation_cfg.get("mode", "legacy")).lower() == "enhanced":
                raw_alerts = deduplicate_alerts_enhanced(
                    raw_alerts, window_minutes=dedup_window, config=investigation_cfg)
            else:
                raw_alerts = deduplicate_alerts(raw_alerts, window_minutes=dedup_window)

        # ── 5. IOC Extraction ─────────────────────────────────────────────────────
        if progress_cb:
            progress_cb("IOC", 0, 1, "Extracting IOCs", None)

        iocs = extract_iocs(events_dicts, alerts=raw_alerts)

        # ── 5b. Watchlist matching ────────────────────────────────────────────────
        watchlist = build_watchlist(config)
        if watchlist.is_enabled():
            iocs = apply_watchlist(iocs, watchlist)

        # ── 6. Correlation ────────────────────────────────────────────────────────
        if progress_cb:
            progress_cb("CORRELATE", 0, 1, "Correlating incidents", None)

        corr_cfg = config.get("correlation", {}) or {}
        corr_window = corr_cfg.get("window_minutes", 60)
        if corr_window is not None:
            corr_window = int(corr_window)
        incidents = correlate_incidents(raw_alerts, window_minutes=corr_window)

        # ── 7. Attack Chain Reconstruction ────────────────────────────────────────
        if progress_cb:
            progress_cb("CHAIN", 0, 1, "Reconstructing attack chains", None)

        chains = reconstruct_attack_chains(raw_alerts, incidents)

        # ── 8. Triage ─────────────────────────────────────────────────────────────
        triage = triage_incidents(incidents, raw_alerts, iocs, config.get("triage"))

        # ── 9. MITRE Coverage ─────────────────────────────────────────────────────
        mitre_coverage = build_mitre_coverage(raw_alerts)

        # ── 10. Risk Scoring ──────────────────────────────────────────────────────
        if progress_cb:
            progress_cb("RISK", 0, 1, "Calculating risk score", None)

        risk = calculate_risk_score(
            raw_alerts,
            iocs=iocs,
            asset_inventory=config.get("asset_inventory"),
            attack_chains=chains,  # ← FIXED: pass chains for accurate stage scoring
        )

        # ── 11. Entity Graph ──────────────────────────────────────────────────────
        entity_graph = _build_entity_graph(raw_alerts, incidents)

        # ── 12. Finalise ──────────────────────────────────────────────────────────
        t_end = time.time()
        result.completed_at = datetime.now(timezone.utc).isoformat()
        result.execution_time_secs = round(t_end - t_start, 2)

        for _a in raw_alerts:
            _a["explanation"] = explain_alert(_a)

        if investigation_identity.is_enrichment_enabled():
            context = build_investigation_context(raw_alerts)
            result.investigation_context = context
            relationships = build_relationships(context, raw_alerts)
            result.investigation_relationships = relationships
            result.risk_intelligence = assess_investigation(
                raw_alerts, context=context, relationships=relationships,
                evidence_manifest=result.evidence,
            )
            result.asset_intelligence = build_asset_intelligence(raw_alerts, events_dicts)
            # Content-derived so story digests are reproducible across runs;
            # the volatile scan_id is intentionally not used here.
            _story_inv_id = "INV-" + hashlib.sha256(
                "|".join(sorted(str(a.get("alert_id") or "") for a in raw_alerts)).encode()
            ).hexdigest()[:12].upper()
            result.attack_story = build_attack_story(
                raw_alerts, incidents=incidents, chains=chains, context=context,
                relationships=relationships, risk_intelligence=result.risk_intelligence,
                asset_intelligence=result.asset_intelligence,
                investigation_id=_story_inv_id,
            )

        result.timeline           = build_timeline(raw_alerts)
        result.cognitive_investigation = build_cognitive_investigation(
            raw_alerts,
            incidents=incidents,
            ingestion_detail=result.ingestion_detail,
            evidence_manifest=result.evidence,
        )
        result.evidence["workspace"] = build_evidence_workspace(
            raw_alerts,
            incidents=incidents,
            attack_chains=chains,
            evidence_manifest=result.evidence,
            cognitive_investigation=result.cognitive_investigation,
            ingestion_detail=result.ingestion_detail,
        )
        result.alerts             = raw_alerts
        result.incidents          = incidents
        result.triage             = triage
        result.analytics          = build_analytics(events_dicts)
        result.attack_chains      = chains
        result.iocs               = iocs
        result.mitre_coverage     = mitre_coverage
        result.risk_score         = risk
        result.entity_graph       = entity_graph

        result.alert_count         = len(raw_alerts)
        result.incident_count      = len(incidents)
        result.ioc_count           = iocs.get("unique_total", 0)
        result.mitre_technique_count = mitre_coverage.get("unique_techniques", 0)
        result.overall_risk        = risk.get("classification", "LOW")

        limited = [f.path for f in agg.files if f.limit_reached]
        result.detection_metrics = {
            **result.detection_metrics,
            "sigma": sigma_info,
            "suppression": suppression_info,
            "limits": {
                "max_events": max_events,
                "event_limit_reached": bool(limited),
                "files_affected": [Path(p).name for p in limited],
            },
        }

        # AUD-RISK-01: report assessability explicitly.  No parsed events is never
        # equivalent to "no suspicious activity": the input may be unsupported,
        # empty, corrupted or entirely unrecognised.
        result.analysis_status = _assessment_status(result)
        if result.analysis_status in ("NOT ASSESSABLE", "UNSUPPORTED INPUT"):
            result.overall_risk = "NOT ASSESSABLE"
            risk_note = (
                f" {result.analysis_status}: no events could be analysed, so the "
                "numeric score below reflects only the absence of observed alerts "
                "and is NOT a security risk verdict."
            )
            result.risk_score = {**result.risk_score,
                                 "explanation": str(result.risk_score.get("explanation", "")) + risk_note,
                                 "not_assessable": True}
        elif result.analysis_status == "PARTIAL ANALYSIS":
            risk_note = (
                " PARTIAL ANALYSIS: some input lines were not parsed; "
                "findings may be incomplete."
            )
            result.risk_score = {**result.risk_score,
                                 "explanation": str(result.risk_score.get("explanation", "")) + risk_note}

        return result   
    finally:
        investigation_identity.reset_enrichment(enrichment_token)
        events_dicts.close()
        if owned_identity is not None and owned_identity.exists():
            try:
                remove_identity_tree(owned_identity)
            except Exception:
                pass
