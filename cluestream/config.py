"""
CLUESTREAM configuration: defaults < config.yaml < --config file < CLI --set overrides.

Search order for the config file when --config is not given:
  1. $CLUESTREAM_CONFIG
  2. ./config.yaml
  3. ~/.cluestream/config.yaml
"""
from __future__ import annotations

import copy
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML is a declared dependency
    yaml = None

from .engine import DEFAULT_DETECTION
from .mode import OperationMode

DEFAULT_CONFIG: Dict[str, Any] = {
    "default_year": "auto",          # year for syslog lines without one: "auto" or e.g. 2026
    "max_line_length": 8192,         # characters; longer lines are truncated before parsing
    "max_events": 1_000_000,         # events analysed per run (memory guard, ~2 KB RAM each); extra input is skipped and reported
    "max_decompressed_mb": 256,      # decompression-bomb guard per input file
    "detection": copy.deepcopy(DEFAULT_DETECTION),
    "dedup": {"window_minutes": 5},        # anchor-based alert deduplication window
    "correlation": {"window_minutes": 60}, # explicit incident correlation window
    "sigma": {
        "enabled": True,
        "include_bundled": True,
        "rules": [],               # extra rule files / directories
        "max_evidence": 25,
    },
    "processing": {                    # Phase 2: event spooling / resource budgets
        "mode": "auto",                # never | auto | always
        "spill_threshold_events": 200000,  # 0 is NOT allowed; auto spills above this count
        "batch_size": 5000,            # spool commit/fetch batch (1..100000)
        "max_spool_mb": 0,             # 0 = unlimited disk usage for the spool
        "spool_dir": "",               # "" = private system temp dir (never under reports/)
        "max_decompressed_total_mb": 0,  # 0 = no run-level byte limit (per-file limit still applies)
        "max_runtime_seconds": 0,       # 0 = no wall-clock limit; POSIX main thread only
        "max_memory_mb": 0,             # 0 = no address-space limit; POSIX only
    },
    "report": {                        # redaction is opt-in: raw evidence stays intact by default
        "redact_sensitive": False,
    },
    "storage": {                       # Phase 5: results-only by default, optional expiring vault
        "retention": {
            "normal_events_hours": 0,  # 0 only: normal raw events are never stored
            "alert_evidence_hours": 0, # 0 = strict "malicious only"; >0 = sealed raw evidence
            "max_events_per_alert": 25,
            "vault_key_file": "",      # required when alert_evidence_hours > 0
            "purge_interval_sec": 3600,
        },
    },
    "investigation": {                 # Phase 4B: evidence-aware dedup is opt-in
        "mode": "legacy",              # legacy | enhanced
        "include_enrichments": False,  # additive identity fields, enhanced mode only
        "max_identity_index_entries": 10000,   # in-memory LRU entries
        "max_identity_spool_mb": 256,          # 0 = unlimited SQLite identity disk usage
        "max_identity_rows": 1000000,          # maximum SQLite identity rows
        "identity_batch_size": 5000,           # batched SQLite commits
        "debug_identity_lifecycle": False,     # test/debug-only bounded root instrumentation
    },
    "suppression": {                   # allowlists - see cluestream/suppression.py
        "source_ips": [], "usernames": [], "hostnames": [], "alert_types": [], "rules": [], "allow_critical": False,
    },
    "mode": {                          # Dual-mode operation (offline | live | hybrid)
        "name": OperationMode.OFFLINE.value,
        "live_bind_host": "127.0.0.1",
        "live_bind_port": 8080,
        "live_cors_origins": [],
        "live_rate_limit_requests": 100,
        "live_rate_limit_window": 60,
        "live_storage_backend": "sqlite",
        "live_storage_path": "./cluestream_live.db",
    },
    # Live-only log collection. Offline mode never imports or starts any of it.
    "collectors": {
        "enabled": False,
        "batch_size": 100,             # events per detection flush
        "buffer_size": 10000,          # bounded queue; oldest events drop when full
        "flush_interval_sec": 5.0,     # periodic flush for low-volume streams
        "window_minutes": 10,          # detection correlation window
        "http": {
            "enabled": False,
            "host": "127.0.0.1",       # loopback by default; TLS proxy for remote forwarders
            "port": 9000,
            "token_file": "",          # REQUIRED when enabled; created 0600 on first start
            "rate_limit_requests": 1000,
            "rate_limit_window": 60,
        },
        "durable_buffer": {
            "enabled": False,          # spill overflow events to a private SQLite spool
            "max_size": 10000,
            "spill_threshold_events": 5000,
            "max_spool_mb": 256,       # 0 = unlimited disk usage
            "spool_dir": "",           # "" = private system temp dir
        },
        "syslog": {
            "enabled": False,
            "host": "127.0.0.1",       # network devices / rsyslog forwarders
            "port": 5140,
            "protocol": "udp",         # udp | tcp
            "max_message_size": 65535,
        },
        "file_watcher": {
            "enabled": False,
            "directory": "",           # drop folder for exports; never a host share mount by default
            "poll_interval": 5.0,
            "max_file_mb": 64,         # per-file size guard
            "max_events_per_file": 10000,
            "file_patterns": [".log", ".txt", ".json", ".jsonl", ".csv",
                              ".xml", ".gz", ".zip", ".evtx", ".pcap", ".pcapng"],
        },
    },
    "triage": {                        # see cluestream/triage.py
        "critical_hosts": [],          # fnmatch patterns, e.g. "dc-*", "*-prod"
        "critical_users": [],          # e.g. "administrator", "svc-*"
    },
}


class ConfigError(ValueError):
    pass


def _merge(base: Dict[str, Any], extra: Dict[str, Any]) -> Dict[str, Any]:
    for k, v in (extra or {}).items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v
    return base


def _coerce(text: str) -> Any:
    low = text.strip().lower()
    if low in ("true", "false"):
        return low == "true"
    for cast in (int, float):
        try:
            return cast(text)
        except ValueError:
            pass
    return text


def parse_overrides(pairs: Optional[Iterable[str]]) -> Dict[str, Any]:
    """['detection.ssh_bruteforce.threshold=3', ...] -> nested dict."""
    out: Dict[str, Any] = {}
    for pair in pairs or []:
        if "=" not in pair:
            raise ConfigError(f"--set expects KEY=VALUE, got: {pair!r}")
        key, value = pair.split("=", 1)
        node = out
        parts = [p for p in key.strip().split(".") if p]
        if not parts:
            raise ConfigError(f"empty key in --set {pair!r}")
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = _coerce(value)
    return out


def _find_file(explicit: Optional[str]) -> Optional[Path]:
    if explicit:
        p = Path(explicit).expanduser()
        if not p.is_file():
            raise ConfigError(f"config file not found: {p}")
        return p
    for cand in (os.environ.get("CLUESTREAM_CONFIG"), "config.yaml",
                 str(Path.home() / ".cluestream" / "config.yaml")):
        if cand and Path(cand).expanduser().is_file():
            return Path(cand).expanduser()
    return None


def _validate(cfg: Dict[str, Any]) -> None:
    inv = cfg.get("investigation") or {}
    if inv.get("mode") not in ("legacy", "enhanced"):
        raise ConfigError("investigation.mode must be 'legacy' or 'enhanced'")
    if not isinstance(inv.get("include_enrichments"), bool):
        raise ConfigError("investigation.include_enrichments must be true or false")
    if not isinstance(inv.get("debug_identity_lifecycle"), bool):
        raise ConfigError("investigation.debug_identity_lifecycle must be true or false")
    for key, lo, hi in (("max_identity_index_entries", 1, 1_000_000),
                        ("max_identity_spool_mb", 0, 1_048_576),
                        ("max_identity_rows", 1, 50_000_000),
                        ("identity_batch_size", 1, 100_000)):
        val = inv.get(key)
        if isinstance(val, bool) or not isinstance(val, int) or not lo <= val <= hi:
            raise ConfigError(f"investigation.{key} must be an integer between {lo} and {hi}")
    pr = cfg.get("processing") or {}
    if pr.get("mode") not in ("never", "auto", "always"):
        raise ConfigError("processing.mode must be 'never', 'auto' or 'always'")
    for key, lo, hi in (("spill_threshold_events", 1, 50_000_000),
                        ("batch_size", 1, 100_000),
                        ("max_spool_mb", 0, 1_048_576),
                        ("max_decompressed_total_mb", 0, 1_048_576),
                        ("max_runtime_seconds", 0, 86_400),
                        ("max_memory_mb", 0, 1_048_576)):
        val = pr.get(key)
        if isinstance(val, bool) or not isinstance(val, int) or not lo <= val <= hi:
            raise ConfigError(f"processing.{key} must be an integer between {lo} and {hi} (0 = unlimited/disabled where applicable)")
    if not isinstance(pr.get("spool_dir"), str):
        raise ConfigError("processing.spool_dir must be a string path ('' = system temp)")
    det = cfg["detection"]
    for name, sec in det.items():
        if not isinstance(sec, dict):
            continue
        t = sec.get("threshold")
        if t is not None and (not isinstance(t, int) or t < 1):
            raise ConfigError(f"detection.{name}.threshold must be an integer >= 1")
        w = sec.get("window_minutes")
        if w is not None and (not isinstance(w, (int, float)) or w <= 0):
            raise ConfigError(f"detection.{name}.window_minutes must be > 0")
    if not isinstance(det.get("window_minutes"), (int, float)) or det["window_minutes"] <= 0:
        raise ConfigError("detection.window_minutes must be > 0")
    for section in ("dedup", "correlation"):
        sec = cfg.get(section) or {}
        value = sec.get("window_minutes")
        if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0):
            raise ConfigError(f"{section}.window_minutes must be > 0 (or null to disable)")
    from .suppression import validate as _validate_suppression
    _validate_suppression(cfg)
    sg = cfg["sigma"]
    if not isinstance(sg.get("enabled"), bool) or not isinstance(sg.get("include_bundled"), bool):
        raise ConfigError("sigma.enabled and sigma.include_bundled must be true or false")
    if not isinstance(sg.get("rules"), list) or not all(isinstance(r, str) for r in sg["rules"]):
        raise ConfigError("sigma.rules must be a list of paths")
    if not isinstance(sg.get("max_evidence"), int) or not 1 <= sg["max_evidence"] <= 500:
        raise ConfigError("sigma.max_evidence must be an integer between 1 and 500")
    rep = cfg.get("report") or {}
    if not isinstance(rep.get("redact_sensitive"), bool):
        raise ConfigError("report.redact_sensitive must be true or false")
    md_cfg = cfg.get("mode") or {}
    if md_cfg.get("name") not in (m.value for m in OperationMode):
        raise ConfigError(f"mode.name must be one of: {', '.join(m.value for m in OperationMode)}")
    for key in ("live_bind_host", "live_storage_path"):
        val = md_cfg.get(key)
        if val is not None and not isinstance(val, str):
            raise ConfigError(f"mode.{key} must be a string or null")
    for key in ("live_bind_port", "live_rate_limit_requests", "live_rate_limit_window"):
        val = md_cfg.get(key)
        if val is not None and (isinstance(val, bool) or not isinstance(val, int) or val < 1):
            raise ConfigError(f"mode.{key} must be a positive integer")
    if md_cfg.get("live_storage_backend") not in (None, "sqlite", "postgresql", "memory"):
        raise ConfigError("mode.live_storage_backend must be 'sqlite', 'postgresql', 'memory', or null")

    storage_cfg = cfg.get("storage") or {}
    if not isinstance(storage_cfg, dict):
        raise ConfigError("storage must be a mapping")
    retention = storage_cfg.get("retention") or {}
    if not isinstance(retention, dict):
        raise ConfigError("storage.retention must be a mapping")
    normal_hours = retention.get("normal_events_hours", 0)
    if normal_hours != 0:
        raise ConfigError(
            "storage.retention.normal_events_hours must be 0: normal raw events are not stored"
        )
    for key, lo, hi in (("alert_evidence_hours", 0, 8760),
                        ("max_events_per_alert", 1, 1000),
                        ("purge_interval_sec", 60, 86_400)):
        val = retention.get(key)
        if isinstance(val, bool) or not isinstance(val, int) or not lo <= val <= hi:
            raise ConfigError(
                f"storage.retention.{key} must be an integer between {lo} and {hi}"
            )
    if not isinstance(retention.get("vault_key_file"), str):
        raise ConfigError("storage.retention.vault_key_file must be a string path")
    if int(retention.get("alert_evidence_hours", 0)) > 0 \
            and not retention["vault_key_file"].strip():
        raise ConfigError(
            "storage.retention.vault_key_file is required when alert_evidence_hours > 0"
        )

    col = cfg.get("collectors") or {}
    if not isinstance(col, dict):
        raise ConfigError("collectors must be a mapping")
    if not isinstance(col.get("enabled"), bool):
        raise ConfigError("collectors.enabled must be true or false")
    for key, lo, hi in (("batch_size", 1, 100_000),
                        ("buffer_size", 1, 1_000_000),
                        ("window_minutes", 1, 1440)):
        val = col.get(key)
        if isinstance(val, bool) or not isinstance(val, int) or not lo <= val <= hi:
            raise ConfigError(f"collectors.{key} must be an integer between {lo} and {hi}")
    flush_sec = col.get("flush_interval_sec")
    if isinstance(flush_sec, bool) or not isinstance(flush_sec, (int, float)) \
            or not 0.1 <= float(flush_sec) <= 3600:
        raise ConfigError("collectors.flush_interval_sec must be between 0.1 and 3600")
    http = col.get("http") or {}
    if not isinstance(http, dict):
        raise ConfigError("collectors.http must be a mapping")
    if not isinstance(http.get("enabled"), bool):
        raise ConfigError("collectors.http.enabled must be true or false")
    if not isinstance(http.get("host"), str) or not http["host"].strip():
        raise ConfigError("collectors.http.host must be a non-empty string")
    port = http.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ConfigError("collectors.http.port must be an integer between 1 and 65535")
    if not isinstance(http.get("token_file"), str):
        raise ConfigError("collectors.http.token_file must be a string path")
    for key, lo, hi in (("rate_limit_requests", 1, 1_000_000),
                        ("rate_limit_window", 1, 86_400)):
        val = http.get(key)
        if isinstance(val, bool) or not isinstance(val, int) or not lo <= val <= hi:
            raise ConfigError(f"collectors.http.{key} must be an integer between {lo} and {hi}")
    if col.get("enabled") and http.get("enabled") and not http["token_file"].strip():
        raise ConfigError(
            "collectors.http.token_file is required when the HTTP collector is enabled"
        )

    durable = col.get("durable_buffer") or {}
    if not isinstance(durable, dict):
        raise ConfigError("collectors.durable_buffer must be a mapping")
    if not isinstance(durable.get("enabled"), bool):
        raise ConfigError("collectors.durable_buffer.enabled must be true or false")
    for key, lo, hi in (("max_size", 1, 1_000_000),
                        ("spill_threshold_events", 1, 1_000_000),
                        ("max_spool_mb", 0, 1_048_576)):
        val = durable.get(key)
        if isinstance(val, bool) or not isinstance(val, int) or not lo <= val <= hi:
            raise ConfigError(
                f"collectors.durable_buffer.{key} must be an integer between {lo} and {hi}"
            )
    if int(durable["spill_threshold_events"]) > int(durable["max_size"]):
        raise ConfigError(
            "collectors.durable_buffer.spill_threshold_events must be <= max_size"
        )
    if not isinstance(durable.get("spool_dir"), str):
        raise ConfigError("collectors.durable_buffer.spool_dir must be a string path")

    syslog = col.get("syslog") or {}
    if not isinstance(syslog, dict):
        raise ConfigError("collectors.syslog must be a mapping")
    if not isinstance(syslog.get("enabled"), bool):
        raise ConfigError("collectors.syslog.enabled must be true or false")
    if not isinstance(syslog.get("host"), str) or not syslog["host"].strip():
        raise ConfigError("collectors.syslog.host must be a non-empty string")
    sport = syslog.get("port")
    if isinstance(sport, bool) or not isinstance(sport, int) or not 1 <= sport <= 65535:
        raise ConfigError("collectors.syslog.port must be an integer between 1 and 65535")
    if syslog.get("protocol") not in ("udp", "tcp"):
        raise ConfigError("collectors.syslog.protocol must be 'udp' or 'tcp'")
    msize = syslog.get("max_message_size")
    if isinstance(msize, bool) or not isinstance(msize, int) or not 1 <= msize <= 1_048_576:
        raise ConfigError("collectors.syslog.max_message_size must be between 1 and 1048576")

    watcher = col.get("file_watcher") or {}
    if not isinstance(watcher, dict):
        raise ConfigError("collectors.file_watcher must be a mapping")
    if not isinstance(watcher.get("enabled"), bool):
        raise ConfigError("collectors.file_watcher.enabled must be true or false")
    if not isinstance(watcher.get("directory"), str):
        raise ConfigError("collectors.file_watcher.directory must be a string path")
    poll = watcher.get("poll_interval")
    if isinstance(poll, bool) or not isinstance(poll, (int, float)) or not 0.5 <= float(poll) <= 3600:
        raise ConfigError("collectors.file_watcher.poll_interval must be between 0.5 and 3600")
    for key, lo, hi in (("max_file_mb", 1, 4096),
                        ("max_events_per_file", 1, 1_000_000)):
        val = watcher.get(key)
        if isinstance(val, bool) or not isinstance(val, int) or not lo <= val <= hi:
            raise ConfigError(
                f"collectors.file_watcher.{key} must be an integer between {lo} and {hi}"
            )
    patterns = watcher.get("file_patterns")
    if not isinstance(patterns, list) or not patterns \
            or not all(isinstance(p, str) and p.startswith(".") for p in patterns):
        raise ConfigError(
            "collectors.file_watcher.file_patterns must be a list of extensions like '.log'"
        )

    any_source = any((http.get("enabled"), syslog.get("enabled"), watcher.get("enabled")))
    if any_source and not col.get("enabled"):
        raise ConfigError("collectors.enabled must be true when a collector source is enabled")
    if watcher.get("enabled") and not watcher["directory"].strip():
        raise ConfigError(
            "collectors.file_watcher.directory is required when the file watcher is enabled"
        )
    tr = cfg.get("triage")
    if not isinstance(tr, dict) or not all(
            isinstance(tr.get(k), list) and all(isinstance(x, str) for x in tr[k])
            for k in ("critical_hosts", "critical_users")):
        raise ConfigError("triage.critical_hosts and triage.critical_users must be lists of strings")
    ml = cfg["max_line_length"]
    if not isinstance(ml, int) or not 256 <= ml <= 1_048_576:
        raise ConfigError("max_line_length must be an integer between 256 and 1048576")
    me = cfg["max_events"]
    if isinstance(me, bool) or not isinstance(me, int) or not 1000 <= me <= 50_000_000:
        raise ConfigError("max_events must be an integer between 1000 and 50000000")
    md = cfg["max_decompressed_mb"]
    if not isinstance(md, (int, float)) or not 1 <= md <= 4096:
        raise ConfigError("max_decompressed_mb must be between 1 and 4096")
    dy = cfg["default_year"]
    # CLUESTREAM fix (AUD-CONFIG-01): enforce the documented four-digit year, not merely digits.
    if str(dy).lower() != "auto" and not re.fullmatch(r"\d{4}", str(dy)):
        raise ConfigError("default_year must be 'auto' or a four-digit year")

def load_config(path: Optional[str] = None,
                overrides: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    found = _find_file(path)
    if found is not None:
        if yaml is None:
            raise ConfigError("PyYAML is required to read config files")
        try:
            data = yaml.safe_load(found.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            raise ConfigError(f"invalid YAML in {found}: {exc}") from exc
        if not isinstance(data, dict):
            raise ConfigError(f"{found}: top level must be a mapping")
        _merge(cfg, data)
    _merge(cfg, overrides or {})
    _validate(cfg)
    cfg["_source"] = str(found) if found else "built-in defaults"
    return cfg
