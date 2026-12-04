"""
CLUESTREAM — Professional Offline Command Line Interface
Operates cleanly like standard security CLIs (Nmap, Zeek, Velociraptor).
Zero stack-traces during standard operations. Full banner, progress, and summaries.
"""
from __future__ import annotations

import argparse
import os
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core.constants import (
    VERSION, PRODUCT, DESCRIPTION,
    ALL_REPORT_FORMATS, DEFAULT_REPORT_FORMATS, OPTIONAL_REPORT_FORMATS,
)
from .banner import render_banner, render_completion, render_phase
from .core.models import AnalysisResult
from .pipeline import run_analysis
from .reporter import (
    save_json_report,
    save_text_report,
    save_html_report,
    save_pdf_report,
    save_docx_report,
)
from .config import load_config, parse_overrides, ConfigError
from .mode import OperationMode, detect_mode, is_live
from .sigma import bundled_rules_dir, load_rules

def _default_reports_dir() -> Path:
    """Dev installs keep ``<project>/reports``; global pipx installs use a
    stable user directory instead of a path inside site-packages (which would
    be buried in the venv and lost on reinstall)."""
    candidate = Path(__file__).resolve().parent.parent / "reports"
    if any(part in ("site-packages", "dist-packages") for part in candidate.parts):
        return Path.home() / "cluestream-reports"
    return candidate


_PROJECT_REPORTS = str(_default_reports_dir())


def _print_startup_banner(scan_id: str, input_source: str, started_at: str) -> None:
    """Compact identity + scan metadata. Shown only for ``analyze`` runs."""
    print(render_banner())
    print()
    print("Mode         : Offline Analysis")
    print(f"Input Source : {input_source}")
    print(f"Started      : {started_at}")
    # Scan ID is reported once, in the completion summary (no duplication).
    print()


def _print_discovery_phase(files: List[str], is_dir: bool) -> None:
    print(render_phase("DISCOVERY"))
    if is_dir:
        print(f"Files discovered: {len(files)} (recursive directory scan)")
    else:
        print(f"Files discovered: {len(files)} (single file)")
    for f in files[:6]:
        print(f"  {os.path.basename(f)}")
    if len(files) > 6:
        print(f"  ... and {len(files) - 6} more")
    print()


def _print_ingestion_progress(idx: int, total: int, filepath: str, status_ok: bool | str) -> None:
    fname = os.path.basename(filepath)
    if isinstance(status_ok, str):
        status_str = status_ok
    else:
        status_str = "OK" if status_ok else "FAIL"
    print(f"[{idx:02d}/{total:02d}] {fname} -> {status_str}")


def _print_completion_screen(
    res: AnalysisResult, reports_dir: str, written: List[str],
    chosen_formats: Optional[List[str]] = None,
) -> None:
    print()
    print(render_completion())
    print()
    print(f"Scan ID           : {res.scan_id}")
    print()
    print(f"Files Discovered  : {res.files_discovered}")
    print(f"Files Processed   : {res.files_processed}")
    print(f"Files Skipped     : {res.files_skipped}")
    print(f"Files Failed      : {res.files_failed}")
    print(f"Events Parsed     : {res.parsed_events}")
    print()
    print(f"Alerts Generated  : {res.alert_count}")
    print(f"Incidents Created : {res.incident_count}")
    print()
    print(f"MITRE Techniques  : {res.mitre_technique_count}")
    print(f"IOCs Extracted    : {res.ioc_count}")
    print()
    print(f"Status            : {res.analysis_status}")
    print(f"Overall Risk      : {res.overall_risk} ({res.risk_score.get('risk_score', 0):.1f}/100)")
    if res.overall_risk == "NOT ASSESSABLE":
        print("[!] No events could be analysed. This is NOT a clean result - check the "
              "input format, encoding and ingestion details before drawing conclusions.")
    print()
    print(f"Execution Time    : {res.execution_time_secs:.2f} s")
    print()
    limits = (res.detection_metrics or {}).get("limits", {})
    if limits.get("event_limit_reached"):
        print(f"[!] Event limit reached ({limits['max_events']:,} events): analysis stopped at the configured "
              f"cap; {res.parsed_events:,} events were analysed in this run. Input beyond the cap was not "
              f"processed. Split the input or raise max_events (needs ~2 KB RAM per event).")
        print()
    skipped = [
        f for f in (res.ingestion_detail or {}).get("per_file", [])
        if f.get("skipped_by_limit")
    ]
    if skipped:
        print(f"[!] {len(skipped)} file(s) skipped because the event limit was reached "
              f"(not parse failures). Split the input or raise max_events.")
        print()

    print("Analysis completed.")
    print()
    print("Generated reports:")
    for name in written:
        print(f"[OK] {name}")
    if not written:
        print("  (none)")
    print()
    requested = set(chosen_formats or [])
    for optional in OPTIONAL_REPORT_FORMATS:
        state = "Requested" if optional in requested else "Not requested"
        print(f"{optional.upper()}: {state}")
    print()
    print(f"Reports saved to: {reports_dir}/")
    print()


def analyze_target(
    target_path: str,
    output_dir: str | None = None,
    formats: Optional[List[str]] = None,
    recursive: bool = True,
    window_minutes: Optional[int] = None,
    dedup: bool = True,
    config: Optional[dict] = None,
    exports: Optional[List[str]] = None,
    report_profile: str = "full",
    handoff: bool = False,
    mode: Optional[OperationMode] = None,
) -> AnalysisResult:
    """Core analysis execution engine called by CLI. ``exports`` may contain "ioc_csv" and/or "stix".

    ``report_profile`` selects ``full`` (canonical, lossless) or ``narrative``
    (bounded, omission-accounted analyst view) for all report formats.
    """
    from .reporting.narrative import check_profile
    check_profile(report_profile)
    if output_dir is None:
        output_dir = os.environ.get("CLUESTREAM_REPORTS_DIR", _PROJECT_REPORTS)

    target = Path(target_path).resolve()
    if not target.exists():
        print(f"[-] Target path not found: {target}", file=sys.stderr)
        sys.exit(1)

    # Random suffix prevents two analyses started in the same second from
    # overwriting each other's reports and evidence manifest.
    scan_id = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S") + "_" + secrets.token_hex(3)
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    _print_startup_banner(scan_id, str(target), started_at)

    from .ingestion import discover_files
    is_dir = target.is_dir()
    files = [str(target)] if target.is_file() else discover_files(str(target), recursive=recursive)

    if not files:
        print(f"[-] No supported log files discovered in: {target}", file=sys.stderr)
        sys.exit(1)

    _print_discovery_phase(files, is_dir)

    print("[INGESTION]")

    def progress_callback(stage, idx, total, fp, fstats):
        if stage == "INGEST":
            if fstats is None:
                status = "OK"
            elif getattr(fstats, "skipped_by_limit", False):
                status = "SKIP"
            else:
                status = "OK" if fstats.ok else "FAIL"
            _print_ingestion_progress(idx, total, fp, status)

    from .runtime_limits import runtime_limits
    try:
        with runtime_limits(config):
            res = run_analysis(
                str(target),
                scan_id=scan_id,
                recursive=recursive,
                window_minutes=window_minutes,
                dedup=dedup,
                progress_cb=progress_callback,
                config=config,
            )
    except TimeoutError as exc:
        print(f"[-] {exc}", file=sys.stderr)
        sys.exit(3)

    for rel in ((res.detection_metrics or {}).get("input_relationships") or []):
        print(f"[!] Input relationship ({rel.get('kind')}): "
              f"{', '.join(rel.get('files', []))} — {rel.get('note', '')}", file=sys.stderr)

    print()
    print(f"Events Parsed     : {res.parsed_events}")
    print(f"Malformed Records : {res.malformed_events}")
    print(f"Parse Failures    : {res.parse_failures}")
    print(f"Ingestion Quality : {res.ingestion_quality:.1f}%")

    # Generate Reports
    out_root = Path(output_dir).resolve()
    report_run_dir = out_root / scan_id
    report_run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(report_run_dir, 0o700)
    except OSError:
        pass  # best-effort on platforms without POSIX mode semantics

    result_dict = res.to_dict()
    if (config or {}).get("report", {}).get("redact_sensitive"):
        from .redaction import redact_report_data
        result_dict = redact_report_data(result_dict)
        print("[REDACTION] Credential-like values masked in generated reports.")

    chosen_formats = list(dict.fromkeys(formats)) if formats else list(DEFAULT_REPORT_FORMATS)
    writers = {
        "json": save_json_report, "txt": save_text_report, "html": save_html_report,
        "pdf": save_pdf_report, "docx": save_docx_report,
    }
    # One profile for every format: the bounded narrative is generated once and
    # consumed by all five writers (tribunal condition C4).
    writers = {fmt: (lambda data, path, _fn=fn: _fn(data, path, report_profile))
               for fmt, fn in writers.items()}
    unknown = [fmt for fmt in chosen_formats if fmt not in writers]
    if unknown:
        raise ValueError(f"unsupported report format(s): {', '.join(unknown)}; "
                         f"choose from {', '.join(ALL_REPORT_FORMATS)}")

    written: List[str] = []
    failed: List[str] = []
    out_root_resolved = out_root.resolve()
    for fmt in chosen_formats:
        name = f"incident_report.{fmt}"
        out_file = report_run_dir / name
        try:
            # Defence in depth: a writer may never place a report outside the chosen output root.
            if out_root_resolved not in out_file.resolve().parents:
                raise ValueError("unsafe output path detected")
            writers[fmt](result_dict, str(out_file))
            # Never advertise a file that does not exist or is empty.
            if out_file.is_file() and out_file.stat().st_size > 0:
                written.append(name)
            else:
                failed.append(f"{name}: writer produced no verified output file")
        except Exception as exc:
            failed.append(f"{name}: {exc}")

    from .ioc_export import save_ioc_csv, save_stix
    for kind, fname, saver in (("ioc_csv", "iocs.csv", save_ioc_csv), ("stix", "stix_bundle.json", save_stix)):
        if kind in (exports or []):
            out_file = report_run_dir / fname
            try:
                # Same containment guard and honest verification as the main report writers.
                if out_root_resolved not in out_file.resolve().parents:
                    raise ValueError("unsafe output path detected")
                saver(result_dict, str(out_file))
                if out_file.is_file() and out_file.stat().st_size > 0:
                    written.append(fname)
                else:
                    failed.append(f"{fname}: writer produced no verified output file")
            except Exception as exc:
                failed.append(f"{fname}: {exc}")

    if handoff:
        import hashlib
        import json
        import shutil
        handoff_dir = report_run_dir / "handoff"
        handoff_dir.mkdir(mode=0o700, exist_ok=True)
        try:
            os.chmod(handoff_dir, 0o700)
        except OSError:
            pass
        entries: List[Dict[str, Any]] = []
        for fname in dict.fromkeys(written):
            src = report_run_dir / fname
            if not src.is_file():
                continue
            dst = handoff_dir / fname
            shutil.copy2(src, dst)
            entries.append({
                "filename": fname,
                "size_bytes": dst.stat().st_size,
                "sha256": hashlib.sha256(dst.read_bytes()).hexdigest(),
            })
        index = {
            "product": PRODUCT,
            "product_version": VERSION,
            "scan_id": scan_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "redacted": bool((config or {}).get("report", {}).get("redact_sensitive")),
            "note": "Handoff bundle for sharing; all reports are redacted when --handoff is used.",
            "files": entries,
        }
        (handoff_dir / "INDEX.json").write_text(
            json.dumps(index, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(f"[HANDOFF] Bundle written to: {handoff_dir}")

    _print_completion_screen(res, str(report_run_dir), written, chosen_formats)
    for msg in failed:
        print(f"[!] Could not write {msg}", file=sys.stderr)
    if failed:
        res.report_errors = failed
    return res


def _sigma_command(args) -> int:
    """`cluestream sigma validate|list` - returns the process exit code."""
    if args.sigma_command == "validate":
        sources = args.path
    else:
        sources = ([] if args.no_bundled else [bundled_rules_dir()]) + list(args.rules)
    rules, issues = load_rules(sources)
    if args.sigma_command == "list":
        print(f"{'LEVEL':<14}{'TECHNIQUES':<22}TITLE")
        for r in sorted(rules, key=lambda x: (x.severity != "CRITICAL", x.title)):
            print(f"{r.level:<14}{','.join(r.techniques) or '-':<22}{r.title}")
    errors = [i for i in issues if i.kind == "error"]
    for i in issues:
        print(i, file=sys.stderr)
    print(f"{len(rules)} rule(s) OK, {len(errors)} error(s), "
          f"{sum(1 for i in issues if i.kind == 'unsupported')} unsupported, "
          f"{sum(1 for i in issues if i.kind == 'warning')} warning(s).")
    return 1 if errors else 0


def _config_from_args(args) -> dict:
    """Build the effective config (defaults < file < --set < shortcut flags)."""
    overrides = parse_overrides(getattr(args, "overrides", []))
    if getattr(args, "threshold", None) is not None:
        overrides.setdefault("detection", {}).setdefault("ssh_bruteforce", {})["threshold"] = args.threshold
    if getattr(args, "rules", None) and args.command == "analyze":
        overrides.setdefault("sigma", {})["rules"] = list(args.rules)
    if getattr(args, "no_sigma", False):
        overrides.setdefault("sigma", {})["enabled"] = False
    if getattr(args, "max_events", None) is not None:
        # Route the shortcut through load_config so _validate() enforces the
        # same 1000..50000000 bounds as --set max_events=...
        overrides["max_events"] = args.max_events
    if getattr(args, "redact", False) or getattr(args, "handoff", False):
        overrides.setdefault("report", {})["redact_sensitive"] = True
    try:
        return load_config(getattr(args, "config", None), overrides)
    except ConfigError as exc:
        print(f"[-] Configuration error: {exc}", file=sys.stderr)
        sys.exit(2)


def _make_output_safe() -> None:
    """Never crash on a legacy console encoding (Windows cp1252/cp437 when output is piped, ascii in minimal
    containers): unencodable characters such as box-drawing lines become '?' instead of raising."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def _parse_format_spec(spec: str) -> List[str]:
    """Parse a comma-separated report-format list. Raises ValueError with a clear message."""
    parts = [p.strip().lower() for p in str(spec).split(",") if p.strip()]
    if not parts:
        raise ValueError("empty report-format selection")
    unknown = [p for p in parts if p not in ALL_REPORT_FORMATS]
    if unknown:
        raise ValueError(f"unsupported report format(s): {', '.join(unknown)}; "
                         f"choose from {', '.join(ALL_REPORT_FORMATS)}")
    return list(dict.fromkeys(parts))


def _is_format_spec(value: str) -> bool:
    """True when a --output value is a format selection rather than a legacy directory path.

    A comma alone is not enough: every token must be a known report format.
    Otherwise a legacy directory legitimately named e.g. ``reports,v2`` would
    be misparsed as a format list and rejected.
    """
    parts = [p.strip().lower() for p in str(value).split(",") if p.strip()]
    return bool(parts) and all(p in ALL_REPORT_FORMATS for p in parts)


def _safe_output_dir(value: str) -> str:
    """Validate and normalise an output directory (no NUL bytes, no symlink escape)."""
    if not value or "\x00" in value:
        raise ValueError("unsafe output path")
    return str(Path(value).expanduser().resolve())


def _port_number(value: str) -> int:
    """argparse type for a TCP port, rejected before any server is started."""
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"invalid port: {value!r}") from None
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port out of range (1-65535): {port}")
    return port


def _main_impl(argv: Optional[List[str]] = None) -> None:
    _make_output_safe()
    parser = argparse.ArgumentParser(
        prog="cluestream",
        description=f"{PRODUCT} {VERSION} — heuristic log-triage and incident-report tool",
    )
    sub = parser.add_subparsers(dest="command")

    # analyze
    analyze_parser = sub.add_parser("analyze", help="Analyze log file or directory and generate SOC dossiers")
    analyze_parser.add_argument("target", help="Path to log file or directory")
    analyze_parser.add_argument(
        "--output", dest="output_spec", default=None, metavar="FORMATS|DIR",
        help=("Report formats as a comma-separated list (json, html, txt, pdf, docx) "
              "or a legacy output directory. Default: json,html,txt. "
              "Examples: --output pdf,docx ; --output json ; --output ./reports"))
    analyze_parser.add_argument(
        "-o", "--output-dir", dest="output_dir", default=None, metavar="DIR",
        help=f"Output directory for reports (default: {_PROJECT_REPORTS}). Unambiguous alternative to a path-like --output.")
    analyze_parser.add_argument(
        "--formats", dest="formats_spec", default=None, metavar="FORMATS",
        help="Explicit comma-separated report formats (same syntax as --output); overrides the default set.")
    analyze_parser.add_argument(
        "--report-profile", dest="report_profile", choices=("full", "narrative"),
        default=os.environ.get("CLUESTREAM_REPORT_PROFILE", "full"),
        help=("Report profile: 'full' (canonical, exhaustive) or 'narrative' "
              "(bounded top-10, deduplicated, omission-accounted). "
              "Default: full, or CLUESTREAM_REPORT_PROFILE if set."))
    analyze_parser.add_argument(
        "--narrative", dest="narrative_shortcut", action="store_true",
        help="Shortcut for --report-profile narrative (analyst-first concise reports).")
    analyze_parser.add_argument(
        "--max-events", dest="max_events", type=int, default=None, metavar="N",
        help="Maximum events to analyse per run (overrides config max_events).")
    analyze_parser.add_argument("--window", "-w", type=int, default=None,
                                help="Sliding time window in minutes (default: detection.window_minutes from config, 10)")
    analyze_parser.add_argument("--config", help="Path to config.yaml (default: ./config.yaml, then ~/.cluestream/config.yaml)")
    analyze_parser.add_argument("--mode", choices=["offline", "live", "hybrid"],
                                default=os.environ.get("CLUESTREAM_MODE", "offline"),
                                help="Operation mode: offline (default), live, or hybrid")
    analyze_parser.add_argument("--set", dest="overrides", action="append", metavar="KEY=VALUE", default=[],
                                help="Override a config value, e.g. --set detection.ssh_bruteforce.threshold=3 (repeatable)")
    analyze_parser.add_argument("--rules", action="append", default=[], metavar="PATH",
                                help="Extra Sigma rule file or directory (repeatable)")
    analyze_parser.add_argument("--no-sigma", action="store_true", help="Disable Sigma rule evaluation")
    analyze_parser.add_argument("--threshold", type=int, default=None,
                                help="Shortcut for detection.ssh_bruteforce.threshold (failed logins per IP)")
    analyze_parser.add_argument("--no-dedup", action="store_true", help="Disable alert deduplication")
    analyze_parser.add_argument("--html", action="store_true", help="Generate HTML report only")
    analyze_parser.add_argument("--json", action="store_true", help="Generate JSON report only")
    analyze_parser.add_argument("--pdf", action="store_true", help="Generate PDF dossier only")
    analyze_parser.add_argument("--docx", action="store_true", help="Generate DOCX dossier only")
    analyze_parser.add_argument("--txt", action="store_true", help="Generate TXT report only")
    analyze_parser.add_argument("--ioc-csv", action="store_true", help="Also write iocs.csv (spreadsheet-safe) next to the reports")
    analyze_parser.add_argument("--stix", action="store_true", help="Also write stix_bundle.json (STIX 2.1) next to the reports")
    analyze_parser.add_argument("--redact", action="store_true",
                                help="Mask credential-like strings in raw evidence before writing reports (report.redact_sensitive)")
    analyze_parser.add_argument("--handoff", action="store_true",
                                help="Also write a redacted handoff/ bundle with an INDEX.json of report hashes")

    # ioc
    ioc_parser = sub.add_parser("ioc", help="Extract and classify IOCs from target")
    ioc_parser.add_argument("target", help="Path to log file or directory")
    ioc_parser.add_argument("--config", help="Path to config.yaml")

    # mitre
    mitre_parser = sub.add_parser("mitre", help="Map target logs or findings to MITRE ATT&CK")
    mitre_parser.add_argument("target", help="Path to log file or findings JSON (use '-' with --validate)")
    mitre_parser.add_argument("--config", help="Path to config.yaml")
    mitre_parser.add_argument("--validate", action="store_true",
                              help="Validate bundled mappings against the pinned offline ATT&CK release")

    # version
    sub.add_parser("version", help="Display CLUESTREAM version")

    # Phase 6: collector token lifecycle management
    token_parser = sub.add_parser(
        "collect-token", help="Rotate or inspect the HTTP collector token")
    token_parser.add_argument(
        "--config", help="Path to config.yaml (default: ./config.yaml)")
    token_sub = token_parser.add_subparsers(dest="token_command", required=True)
    token_sub.add_parser(
        "rotate", help="Generate a new collector token (requires a live restart)")
    token_sub.add_parser(
        "status", help="Show token file metadata only, never the token")

    # web: delegate to the existing stdlib dashboard entry point (no second server)
    web_parser = sub.add_parser(
        "web", help="Start the local authenticated dashboard (default: http://127.0.0.1:8765)")
    web_parser.add_argument("--host", default="127.0.0.1",
                            help="Bind address (default: 127.0.0.1, localhost only)")
    web_parser.add_argument("--port", type=_port_number, default=8765, metavar="PORT",
                            help="Listen port (default: 8765)")
    web_parser.add_argument("--no-browser", action="store_true",
                            help="Keep the dashboard console-only (no browser is ever auto-launched)")

    # live: start the authenticated REST API and dashboard
    live_parser = sub.add_parser(
        "live", help="Start live REST API (batch event analysis) and dashboard")
    live_parser.add_argument("--host", default=None,
                             help="Bind address (default: mode.live_bind_host, normally 127.0.0.1)")
    live_parser.add_argument("--port", type=_port_number, default=None, metavar="PORT",
                             help="Listen port (default: mode.live_bind_port, normally 8080)")
    live_parser.add_argument("--no-browser", action="store_true",
                             help="Keep the dashboard console-only")

    # safe payload decoding (offline, read-only)
    decode_parser = sub.add_parser(
        "decode", help="Safely decode an encoded payload (never executes content)")
    decode_parser.add_argument("payload", help="Encoded text; quote it in your shell")
    decode_parser.add_argument("--max-depth", type=int, default=4, help="Maximum nesting depth (default: 4)")

    # offline source-IP intelligence
    intel_parser = sub.add_parser(
        "source-intel", help="Classify an IP address using local data only")
    intel_parser.add_argument("ip", help="IPv4 or IPv6 address")
    intel_parser.add_argument("--dataset", help="Optional offline JSON intelligence dataset")

    # investigation views over raw logs (no duplicate alerts)
    investigate_parser = sub.add_parser(
        "investigate", help="Build investigation views from logs without creating alerts")
    inv_sub = investigate_parser.add_subparsers(dest="investigation", required=True)
    auth_inv = inv_sub.add_parser("auth", help="Authentication / SSH investigation summary")
    auth_inv.add_argument("target", help="Log file or directory")
    auth_inv.add_argument("--threshold", type=int, default=3,
                          help="Failures required for a pattern (default: 3)")
    auth_inv.add_argument("--window", type=int, default=10,
                          help="Correlation window in minutes (default: 10)")
    auth_inv.add_argument("--dataset", help="Optional offline JSON IP intelligence dataset")

    sigma_parser = sub.add_parser("sigma", help="Validate or list Sigma rules")
    sigma_sub = sigma_parser.add_subparsers(dest="sigma_command", required=True)
    sv = sigma_sub.add_parser("validate", help="Check rule files and report errors / unsupported features")
    sv.add_argument("path", nargs="+", help="Rule file(s) or directory(ies)")
    sl = sigma_sub.add_parser("list", help="List loaded rules (bundled + --rules)")
    sl.add_argument("--rules", action="append", default=[], metavar="PATH", help="Extra rule file or directory")
    sl.add_argument("--no-bundled", action="store_true", help="Do not include the bundled rules")

    # Offline, deterministic multi-agent idea evaluation (cognitive_review.py).
    review_parser = sub.add_parser(
        "review", help="Offline deterministic multi-perspective review of improvement ideas")
    rv_sub = review_parser.add_subparsers(dest="review_command")
    rv_eval = rv_sub.add_parser(
        "evaluate", help="Evaluate one proposed idea across 11 specialist perspectives")
    rv_eval.add_argument("--title", required=True, help="Short proposal title")
    rv_eval.add_argument("--description", default="", help="What the proposal would change")
    rv_eval.add_argument("--module", action="append", default=[], metavar="NAME",
                         help="Affected module (repeatable)")
    rv_prop = rv_sub.add_parser(
        "proposals", help="Proactively ranked improvement proposals (optionally tailored to a result JSON)")
    rv_prop.add_argument("--result", help="Optional analysis result JSON to tailor proposals")

    # Tier 0 differentiation commands (offline, deterministic, evidence-led).
    diff_parser = sub.add_parser(
        "diff", help="Compare two canonical reports and print a derived change note")
    diff_parser.add_argument("left", help="Left (earlier) report JSON")
    diff_parser.add_argument("right", help="Right (later) report JSON")
    diff_parser.add_argument("-o", "--output-dir", dest="diff_output", default=None,
                             help="Optional directory for diff_report.json and diff_report.txt")

    audit_parser = sub.add_parser(
        "audit", help="Re-verify evidence hashes and internal consistency of a report")
    audit_parser.add_argument("report", help="Report JSON to audit")
    audit_parser.add_argument("--source-dir", default=None,
                              help="Directory or file holding the original source evidence")
    audit_parser.add_argument("-o", "--output-dir", dest="audit_output", default=None,
                              help="Optional directory for audit_report.json and audit_report.txt")

    cov_parser = sub.add_parser(
        "coverage", help="Print an evidence-based detector/Sigma coverage self-assessment")
    cov_parser.add_argument("--report", default=None,
                            help="Optional canonical report to annotate coverage with observed hits")
    cov_parser.add_argument("-o", "--output-dir", dest="coverage_output", default=None,
                            help="Optional directory for coverage_report.json and coverage_report.txt")

    # Tier 1 differentiation commands.
    q_parser = sub.add_parser(
        "quality", help="Score detection quality against the bundled labelled corpus")
    q_parser.add_argument("--corpus", default=None,
                          help="Labelled corpus directory (default: bundled security-log-samples)")
    q_parser.add_argument("--max-files", type=int, default=200,
                          help="Maximum labelled files to assess (default: 200)")
    q_parser.add_argument("-o", "--output-dir", dest="quality_output", default=None,
                          help="Optional directory for quality_report.json and quality_report.md")

    cp_parser = sub.add_parser(
        "chokepoints", help="Rank attack-chain choke points from a canonical report")
    cp_parser.add_argument("report", help="Canonical report JSON")
    cp_parser.add_argument("--top", type=int, default=10, help="Number of controls to show (default: 10)")
    cp_parser.add_argument("-o", "--output-dir", dest="choke_output", default=None,
                           help="Optional directory for chokepoints.json and chokepoints.txt")

    tune_parser = sub.add_parser(
        "tune", help="Derive pilot tuning guidance from a canonical report")
    tune_parser.add_argument("report", help="Canonical report JSON")
    tune_parser.add_argument("-o", "--output-dir", dest="tune_output", default=None,
                             help="Optional directory for tuning_report.json/.txt")

    brief_parser = sub.add_parser(
        "brief", help="Generate a clean, one-look incident brief (PDF / DOCX)")
    brief_parser.add_argument("report", help="Canonical report JSON")
    brief_parser.add_argument("--format", choices=("pdf", "docx", "both"), default="pdf",
                              help="Output format (default: pdf)")
    brief_parser.add_argument("-o", "--out", default=None,
                              help="Output file path (default: incident_brief.<format> next to report)")

    ad_parser = sub.add_parser(
        "adapt", help="Convert a SIEM export into ClueStream JSONL for re-analysis")
    ad_parser.add_argument("vendor", choices=("splunk", "elastic", "sentinel", "wazuh", "graylog"))
    ad_parser.add_argument("source", help="Vendor export file (JSON or CSV)")
    ad_parser.add_argument("--out", required=True, help="Destination .jsonl file")

    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        sys.exit(0)

    if args.command == "version":
        print(f"{PRODUCT} v{VERSION} — {DESCRIPTION}")
        sys.exit(0)

    elif args.command == "collect-token":
        cfg = load_config(getattr(args, "config", None))
        token_file = str(
            ((cfg.get("collectors") or {}).get("http") or {}).get("token_file") or ""
        ).strip()
        if not token_file:
            print("[-] collectors.http.token_file is not configured", file=sys.stderr)
            sys.exit(2)
        try:
            from .streaming.sources.http_collector import rotate_token, token_info
            if args.token_command == "rotate":
                path = rotate_token(token_file)
                print(f"[+] Collector token rotated: {path}")
                print("    Restart 'cluestream live' and update every forwarder.")
            else:
                info = token_info(token_file)
                print(f"Token file : {info['path']}")
                print(f"Exists     : {info['exists']}")
                if info["exists"]:
                    print(f"Mode       : {info['mode']}")
                    print(f"Length     : {info['bytes']} bytes")
                    if info.get("symlink"):
                        print("[-] Token path is a symlink; replace it with a regular file",
                              file=sys.stderr)
        except (ImportError, ValueError, OSError) as exc:
            print(f"[-] Collector token operation failed: {exc}", file=sys.stderr)
            sys.exit(2)
        sys.exit(0)

    elif args.command == "web":
        # The dashboard owns binding, authentication, startup logging and
        # shutdown. Forward only host/port; all credential handling stays in
        # cluestream.web.server (memory-only, rotated per startup).
        from .web.app import main as dashboard_main
        dashboard_argv = ["--host", args.host, "--port", str(args.port)]
        try:
            exit_code = dashboard_main(dashboard_argv)
        except OSError as exc:
            print(f"[-] Could not start dashboard: {exc}", file=sys.stderr)
            sys.exit(1)
        sys.exit(exit_code)

    elif args.command == "live":
        # Start live mode: REST API (batch event analysis) + dashboard.
        mode = detect_mode(args.mode if hasattr(args, "mode") else "live")
        if not is_live(mode):
            print(f"[-] Live mode required for 'live' command, got '{mode.value}'",
                  file=sys.stderr)
            sys.exit(2)
        try:
            from .api.server import create_storage, start_api_server
            from .web.app import main as dashboard_main
            from .web.server import SessionStore
        except ImportError as exc:
            print(f"[-] Live mode dependencies not available: {exc}", file=sys.stderr)
            print("    Install the package with: pip install cluestream", file=sys.stderr)
            sys.exit(1)
        cfg = load_config()
        from .api.handlers._persist import configure_from_config
        configure_from_config(cfg)
        retention_cfg = ((cfg.get("storage") or {}).get("retention") or {})
        live_cfg = cfg.get("mode", {})
        collectors_cfg = cfg.get("collectors") or {}
        http_cfg = collectors_cfg.get("http") or {}
        syslog_cfg = collectors_cfg.get("syslog") or {}
        watcher_cfg = collectors_cfg.get("file_watcher") or {}
        live_host = args.host or str(live_cfg.get("live_bind_host", "127.0.0.1"))
        live_port = args.port or int(live_cfg.get("live_bind_port", 8080))
        dashboard_port = 8765 if live_port != 8765 else 8766
        print(f"[+] ClueStream live API starting on {live_host}:{live_port}")
        print(f"[+] ClueStream live dashboard starting on {live_host}:{dashboard_port}")

        # One storage instance is shared by the API, the HTTP collector and the
        # dashboard. Only results are persisted; raw events are not retained.
        storage = create_storage(live_cfg)

        purger = None
        if int(retention_cfg.get("alert_evidence_hours", 0) or 0) > 0:
            from .storage.retention import RetentionPurger
            purger = RetentionPurger(
                storage,
                interval_sec=float(retention_cfg.get("purge_interval_sec", 3600)),
            )
            purger.start()
            print(f"[+] Raw evidence vault enabled "
                  f"({retention_cfg.get('alert_evidence_hours')}h TTL, sealed)")
        else:
            print("[-] Raw evidence vault disabled (results-only storage)")

        manager = None
        source_enabled = any(
            bool(section.get("enabled"))
            for section in (http_cfg, syslog_cfg, watcher_cfg)
        )
        if collectors_cfg.get("enabled") and source_enabled:
            try:
                from .api.middleware.rate_limit import APIRateLimiter
                from .api.handlers._persist import (
                    persist_alert_entities, persist_alerts,
                )
                from .streaming.manager import StreamingManager
            except ImportError as exc:
                print(f"[-] Streaming components unavailable: {exc}", file=sys.stderr)
                sys.exit(1)

            durable_cfg = collectors_cfg.get("durable_buffer") or {}
            injected_buffer = None
            if durable_cfg.get("enabled"):
                from .streaming.durable_buffer import DurableEventBuffer
                injected_buffer = DurableEventBuffer(
                    max_size=int(durable_cfg.get("max_size", 10000)),
                    spill_threshold_events=int(
                        durable_cfg.get("spill_threshold_events", 5000)
                    ),
                    max_spool_mb=int(durable_cfg.get("max_spool_mb", 256)),
                    spool_dir=str(durable_cfg.get("spool_dir") or "") or None,
                )
                print("[+] Durable event buffer enabled (disk spill)")

            manager = StreamingManager(
                mode=mode,
                buffer_size=int(collectors_cfg.get("buffer_size", 10000)),
                batch_size=int(collectors_cfg.get("batch_size", 100)),
                flush_interval_sec=float(collectors_cfg.get("flush_interval_sec", 5.0)),
                window_minutes=int(collectors_cfg.get("window_minutes", 10)),
                buffer=injected_buffer,
            )

            def _store_stream_alerts(alerts):
                ids = persist_alerts(alerts, storage)
                persist_alert_entities(alerts, storage)
                return ids

            manager.set_alert_callback(_store_stream_alerts)

            # 1. HTTP collector for forwarders (Winlogbeat/Filebeat/rsyslog/fluent-bit)
            if http_cfg.get("enabled"):
                try:
                    from .streaming.sources.http_collector import (
                        HTTPLogCollector, resolve_collector_token,
                    )
                    token = resolve_collector_token(http_cfg)
                    if not token:
                        raise ValueError(
                            "collectors.http.token_file is required when enabled"
                        )
                except (ImportError, ValueError, OSError) as exc:
                    print(f"[-] HTTP log collector not started: {exc}", file=sys.stderr)
                    sys.exit(2)
                collector = HTTPLogCollector(
                    host=str(http_cfg.get("host", live_host)),
                    port=int(http_cfg.get("port", 9000)),
                    mode=mode,
                    token=token,
                    rate_limiter=APIRateLimiter(
                        window_seconds=int(http_cfg.get("rate_limit_window", 60)),
                        max_requests=int(http_cfg.get("rate_limit_requests", 1000)),
                    ),
                    callback=lambda event: manager.ingest_batch([event]),
                )
                manager.add_source(collector)
                print(f"[+] HTTP log collector on {collector.host}:{collector.port}/api/v1/logs "
                      f"(Bearer token from {http_cfg.get('token_file')})")
            else:
                print("[-] HTTP log collector disabled (collectors.http.enabled: false)")

            # 2. Syslog listener for network devices and rsyslog forwarders
            if syslog_cfg.get("enabled"):
                try:
                    from .streaming.sources.syslog import SyslogListener
                except ImportError as exc:
                    print(f"[-] Syslog listener unavailable: {exc}", file=sys.stderr)
                    sys.exit(1)
                listener = SyslogListener(
                    host=str(syslog_cfg.get("host", "127.0.0.1")),
                    port=int(syslog_cfg.get("port", 5140)),
                    protocol=str(syslog_cfg.get("protocol", "udp")),
                    mode=mode,
                    max_message_size=int(syslog_cfg.get("max_message_size", 65535)),
                    callback=lambda text, addr: manager.ingest_batch([text]),
                )
                manager.add_source(listener)
                print(f"[+] Syslog listener on {listener.protocol}://{listener.host}:{listener.port}")
            else:
                print("[-] Syslog listener disabled (collectors.syslog.enabled: false)")

            # 3. File watcher for exported logs / drop folders
            if watcher_cfg.get("enabled"):
                try:
                    from .streaming.sources.file_watcher import FileWatcher
                except ImportError as exc:
                    print(f"[-] File watcher unavailable: {exc}", file=sys.stderr)
                    sys.exit(1)
                watcher = FileWatcher(
                    directory=str(watcher_cfg.get("directory") or ""),
                    mode=mode,
                    poll_interval=float(watcher_cfg.get("poll_interval", 5.0)),
                    file_patterns=list(watcher_cfg.get("file_patterns") or [".log"]),
                    callback=lambda path: manager.ingest_file(
                        path,
                        max_mb=float(watcher_cfg.get("max_file_mb", 64)),
                        max_events=int(watcher_cfg.get("max_events_per_file", 10000)),
                    ),
                )
                manager.add_source(watcher)
                print(f"[+] File watcher on {watcher.directory}")
            else:
                print("[-] File watcher disabled (collectors.file_watcher.enabled: false)")
        else:
            print("[-] Log collectors disabled (collectors.enabled: false)")

        # Start API server in background thread, then dashboard in foreground
        import threading
        shared_sessions = SessionStore()
        api_thread = threading.Thread(
            target=start_api_server,
            args=(live_host, live_port),
            kwargs={
                "mode": mode,
                "sessions": shared_sessions,
                "storage": storage,
                "stream_manager": manager,
            },
            daemon=True,
        )
        api_thread.start()
        if manager is not None:
            manager.start()
        dashboard_argv = ["--host", live_host, "--port", str(dashboard_port), "--mode", mode.value]
        if args.no_browser:
            dashboard_argv.append("--no-browser")
        try:
            exit_code = dashboard_main(dashboard_argv)
        except OSError as exc:
            print(f"[-] Could not start dashboard: {exc}", file=sys.stderr)
            sys.exit(1)
        finally:
            if manager is not None:
                manager.stop()
                event_buffer = getattr(manager, "buffer", None)
                if event_buffer is not None and hasattr(event_buffer, "close"):
                    event_buffer.close()
            if purger is not None:
                purger.stop()
            storage.close()
        sys.exit(exit_code)

    elif args.command == "decode":
        import json
        from .payload import analyze_payload
        try:
            report = analyze_payload(args.payload, max_depth=args.max_depth)
        except ValueError as exc:
            print(f"[-] Invalid option: {exc}", file=sys.stderr)
            sys.exit(2)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        sys.exit(0)

    elif args.command == "source-intel":
        import json
        from .source_intel import OfflineIntelDataset, IntelDatasetError, classify_ip
        dataset = None
        if args.dataset:
            try:
                dataset = OfflineIntelDataset(args.dataset)
            except IntelDatasetError as exc:
                print(f"[-] Dataset error: {exc}", file=sys.stderr)
                sys.exit(2)
        print(json.dumps(classify_ip(args.ip, dataset), indent=2, ensure_ascii=False))
        sys.exit(0)

    elif args.command == "investigate":
        import json
        from .auth_investigation import authentication_incident_summary
        from .distributed import correlate_distributed_activity
        from .ingestion import LogParser, discover_files
        from .source_intel import OfflineIntelDataset, IntelDatasetError, summarize_sources
        cfg = load_config()
        p = Path(args.target)
        if p.is_file():
            files = [str(p)]
        else:
            files = discover_files(str(p), recursive=True)
        parser = LogParser(
            default_year=cfg.get("default_year", "auto"),
            max_line_length=int(cfg.get("max_line_length", 8192)),
            max_input_mb=float(cfg.get("max_decompressed_mb", 256)),
        )
        events = []
        max_events = int(cfg.get("max_events", 1_000_000))
        for fp in files:
            parsed, _ = parser.parse_file(fp, max_events=max(0, max_events - len(events)))
            events.extend(ev if isinstance(ev, dict) else ev.to_dict() for ev in parsed)
        dataset = None
        if getattr(args, "dataset", None):
            try:
                dataset = OfflineIntelDataset(args.dataset)
            except IntelDatasetError as exc:
                print(f"[-] Dataset error: {exc}", file=sys.stderr)
                sys.exit(2)
        report = {
            "product": PRODUCT,
            "version": VERSION,
            "mode": "offline investigation views (no alerts generated)",
            "authentication": authentication_incident_summary(
                events, failure_threshold=args.threshold, window_minutes=args.window),
            "distributed_activity": correlate_distributed_activity(
                events, window_minutes=args.window, min_sources=2,
                min_events=max(2, args.threshold)),
            "source_intelligence": summarize_sources(events, dataset),
        }
        print(json.dumps(report, indent=2, ensure_ascii=False, default=str))
        sys.exit(0)

    elif args.command == "sigma":
        sys.exit(_sigma_command(args))

    elif args.command == "review":
        import json
        from .cognitive_review import evaluate_idea, generate_proactive_proposals
        if getattr(args, "review_command", None) == "evaluate":
            output = evaluate_idea(
                args.title, args.description,
                affected_modules=args.module or None,
            )
        else:
            result_dict = None
            if getattr(args, "result", None):
                try:
                    result_dict = json.loads(Path(args.result).read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    print(f"[-] Cannot read analysis result JSON: {exc}", file=sys.stderr)
                    sys.exit(2)
            output = {"proposals": generate_proactive_proposals(result_dict)}
        print(json.dumps(output, indent=2, ensure_ascii=False, default=str))
        sys.exit(0)

    elif args.command == "quality":
        import json
        from .quality import build_quality_report, format_quality
        try:
            result = build_quality_report(getattr(args, "corpus", None),
                                          max_files=getattr(args, "max_files", 200))
        except (OSError, ValueError) as exc:
            print(f"[-] Cannot build quality report: {exc}", file=sys.stderr)
            sys.exit(2)
        print(format_quality(result))
        if getattr(args, "quality_output", None):
            out = Path(args.quality_output)
            out.mkdir(parents=True, exist_ok=True)
            (out / "quality_report.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
            (out / "quality_report.md").write_text(format_quality(result), encoding="utf-8")
        sys.exit(0)

    elif args.command == "tune":
        import json
        from .tuning import build_tuning_report, render_tuning_report
        try:
            report = json.loads(Path(args.report).read_text(encoding="utf-8"))
            result = build_tuning_report(report)
        except (OSError, ValueError) as exc:
            print(f"[-] Cannot derive tuning guidance: {exc}", file=sys.stderr)
            sys.exit(2)
        text = render_tuning_report(result)
        print(text)
        if getattr(args, "tune_output", None):
            out = Path(args.tune_output)
            out.mkdir(parents=True, exist_ok=True)
            (out / "tuning_report.json").write_text(
                json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
            (out / "tuning_report.txt").write_text(text, encoding="utf-8")
        sys.exit(0)

    elif args.command == "brief":
        import json
        from .brief import build_brief, save_brief_docx, save_brief_pdf
        try:
            report = json.loads(Path(args.report).read_text(encoding="utf-8"))
            brief = build_brief(report)
        except (OSError, ValueError) as exc:
            print(f"[-] Cannot build brief: {exc}", file=sys.stderr)
            sys.exit(2)
        fmt = getattr(args, "format", "pdf")
        out = Path(args.out) if getattr(args, "out", None) \
            else Path(args.report).with_name("incident_brief")
        if fmt == "both":
            stem = out.with_suffix("")
            pdf_path, docx_path = stem.with_suffix(".pdf"), stem.with_suffix(".docx")
        elif fmt == "docx":
            pdf_path, docx_path = None, out if out.suffix.lower() == ".docx" else out.with_suffix(".docx")
        else:
            pdf_path, docx_path = out if out.suffix.lower() == ".pdf" else out.with_suffix(".pdf"), None
        try:
            if pdf_path:
                save_brief_pdf(brief, str(pdf_path))
                print(f"[+] PDF brief  : {pdf_path}")
            if docx_path:
                save_brief_docx(brief, str(docx_path))
                print(f"[+] DOCX brief : {docx_path}")
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"[-] Brief generation failed: {exc}", file=sys.stderr)
            sys.exit(2)
        sys.exit(0)

    elif args.command == "chokepoints":
        import json
        from .chokepoint import analyze_chokepoints, format_chokepoints
        try:
            result = analyze_chokepoints(args.report, top_n=getattr(args, "top", 10))
        except (OSError, ValueError) as exc:
            print(f"[-] Cannot analyse choke points: {exc}", file=sys.stderr)
            sys.exit(2)
        print(format_chokepoints(result))
        if getattr(args, "choke_output", None):
            out = Path(args.choke_output)
            out.mkdir(parents=True, exist_ok=True)
            (out / "chokepoints.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
            (out / "chokepoints.txt").write_text(format_chokepoints(result), encoding="utf-8")
        sys.exit(0)

    elif args.command == "adapt":
        import json
        from .adapters.registry import adapt_file
        try:
            result = adapt_file(args.vendor, args.source, args.out)
        except (OSError, ValueError) as exc:
            print(f"[-] Adaptation failed: {exc}", file=sys.stderr)
            sys.exit(2)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        sys.exit(0)

    elif args.command == "diff":
        import json
        from .report_diff import compare_reports, format_diff
        try:
            result = compare_reports(args.left, args.right)
        except (OSError, ValueError) as exc:
            print(f"[-] Cannot compare reports: {exc}", file=sys.stderr)
            sys.exit(2)
        print(format_diff(result))
        if getattr(args, "diff_output", None):
            out = Path(args.diff_output)
            out.mkdir(parents=True, exist_ok=True)
            (out / "diff_report.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
            (out / "diff_report.txt").write_text(format_diff(result), encoding="utf-8")
        sys.exit(0)

    elif args.command == "audit":
        import json
        from .report_audit import audit_report, format_audit
        try:
            result = audit_report(args.report, source_dir=getattr(args, "source_dir", None))
        except OSError as exc:
            print(f"[-] Cannot audit report: {exc}", file=sys.stderr)
            sys.exit(2)
        print(format_audit(result))
        if getattr(args, "audit_output", None):
            out = Path(args.audit_output)
            out.mkdir(parents=True, exist_ok=True)
            (out / "audit_report.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
            (out / "audit_report.txt").write_text(format_audit(result), encoding="utf-8")
        sys.exit(0 if result["verdict"] != "FAIL" else 1)

    elif args.command == "coverage":
        import json
        from .coverage import build_coverage, format_coverage
        try:
            result = build_coverage(getattr(args, "report", None))
        except (OSError, ValueError) as exc:
            print(f"[-] Cannot build coverage assessment: {exc}", file=sys.stderr)
            sys.exit(2)
        print(format_coverage(result))
        if getattr(args, "coverage_output", None):
            out = Path(args.coverage_output)
            out.mkdir(parents=True, exist_ok=True)
            (out / "coverage_report.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
            (out / "coverage_report.txt").write_text(format_coverage(result), encoding="utf-8")
        sys.exit(0)

    elif args.command == "analyze":
        # v4.0.0: JSON + HTML + TXT by default; PDF/DOCX only when explicitly requested.
        # --output is format-aware but remains backward compatible with a legacy directory path;
        # -o/--output-dir is always an unambiguous directory.
        try:
            requested: List[str] = []
            if args.formats_spec:
                requested.extend(_parse_format_spec(args.formats_spec))
            output_dir = _safe_output_dir(args.output_dir) if args.output_dir else None
            if args.output_spec:
                if _is_format_spec(args.output_spec):
                    requested.extend(_parse_format_spec(args.output_spec))
                elif output_dir is None:
                    output_dir = _safe_output_dir(args.output_spec)
                else:
                    # With -o also present the spec is ambiguous. Preserve the
                    # familiar "invalid format" diagnostic for comma-separated
                    # values that were clearly meant as a format list.
                    if "," in str(args.output_spec):
                        _parse_format_spec(args.output_spec)  # raises ValueError -> exit 2
                    print("[-] --output looks like a directory but -o/--output-dir was also given; "
                          "use --output for formats and -o for the directory", file=sys.stderr)
                    sys.exit(2)
            for flag in ("html", "json", "pdf", "docx", "txt"):
                if getattr(args, flag, False):
                    requested.append(flag)
            chosen_formats = list(dict.fromkeys(requested)) if requested else None
        except ValueError as exc:
            print(f"[-] Invalid report output selection: {exc}", file=sys.stderr)
            sys.exit(2)

        cfg = _config_from_args(args)
        resolved_mode = detect_mode(args.mode)
        cfg["mode"] = resolved_mode.value
        report_profile = "narrative" if args.narrative_shortcut else args.report_profile
        res = analyze_target(
            target_path=args.target,
            output_dir=output_dir,
            formats=chosen_formats,
            window_minutes=args.window,
            dedup=not args.no_dedup,
            config=cfg,
            exports=(["ioc_csv"] if args.ioc_csv else []) + (["stix"] if args.stix else []),
            report_profile=report_profile,
            handoff=bool(getattr(args, "handoff", False)),
            mode=resolved_mode,
        )
        if res.report_errors:
            sys.exit(3)

    elif args.command == "ioc":
        res = run_analysis(args.target, progress_cb=None, config=_config_from_args(args))
        iocs = res.iocs
        print(f"\n[+] Unique IOCs Extracted: {res.ioc_count}\n")
        from .core.constants import IOC_CATEGORIES
        for k, label in IOC_CATEGORIES:
            vals = iocs.get(k, [])
            if vals:
                print(f"  {label} ({len(vals)}):")
                for v in vals[:10]:
                    print(f"    • {v}")
                if len(vals) > 10:
                    print(f"    ... and {len(vals)-10} more")
        print()

    elif args.command == "mitre":
        if getattr(args, "validate", False):
            from .mitre_validate import validate_registry
            report = validate_registry()
            print(f"\n[+] MITRE ATT&CK mapping validation (pinned v{report['attack_version']}, offline)")
            print(f"    Reference SHA-256 : {report['reference_sha256']}")
            print(f"    Techniques checked: {report['techniques_checked']} "
                  f"(valid {report['techniques_valid']})")
            print(f"    Alert mappings    : {report['alert_mappings_checked']} "
                  f"(valid {report['alert_mappings_valid']})")
            print(f"    Errors / warnings : {report['errors']} / {report['warnings']}")
            print(f"    Conflicting dupes : {len(report['conflicting_duplicates'])}")
            print("    Provenance        : INFERRED (heuristic; not direct observation)")
            print()
            return
        target = Path(args.target)
        if target.is_file() and target.suffix.lower() == ".json":
            import json
            data = json.loads(target.read_text(encoding="utf-8"))
            mitre_data = data.get("mitre_coverage", {})
            heatmap = mitre_data.get("technique_heatmap", {})
        else:
            res = run_analysis(args.target, progress_cb=None, config=_config_from_args(args))
            heatmap = res.mitre_coverage.get("technique_heatmap", {})

        from .core.constants import MITRE_PROVENANCE_NOTE
        print(f"\n[+] MITRE ATT&CK Techniques ({len(heatmap)}):\n")
        for tid, entry in sorted(heatmap.items()):
            prov = entry.get("provenance", "INFERRED")
            print(f"  {tid:<12} {entry.get('name',''):<40} [{entry.get('tactic','')}] × {entry.get('count',0)} [{prov}]")
        print(f"  Note: {MITRE_PROVENANCE_NOTE}\n")


def main(argv: Optional[List[str]] = None) -> None:
    """Entry point with graceful handling of a closed stdout pipe (``| head``/``| less``).

    Without this, buffered output fails during the interpreter's final flush,
    producing a BrokenPipeError traceback and exit code 120. Redirecting fd 1 to
    os.devnull before exiting makes that final flush a no-op.
    """
    try:
        try:
            _main_impl(argv)
        finally:
            # Force buffered output through the pipe while the handler is active
            # so a late failure is caught here, not at interpreter shutdown
            # (this also covers commands that finish via sys.exit()).
            sys.stdout.flush()
            sys.stderr.flush()
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except Exception:
            pass  # e.g. pytest capture replaced stdout with a stream without a fileno
        raise SystemExit(0)


if __name__ == "__main__":
    main()   
