"""
Backward-compatible facade: the detection engine now lives in the
`cluestream.detections` package (authentication, windows, active_directory,
web, network, dns, cloud, chain, registry, behavioral, extended).

Existing imports such as `from cluestream.engine import run_all_detections`
keep working via this module.

New detections added in v2.3+ (behavioral, extended) are NOT re-exported
here — import them directly:
    from cluestream.detections.behavioral import detect_anomaly
    from cluestream.detections.extended import detect_extended
"""
from __future__ import annotations

from .detections import (
    _LOGIN_PATH,
    _SCANNER_UA,
    _SENSITIVE_FILES,
    _Windows,
    _build_evidence,
    _det_id,
    _ev_to_dict,
    _field,
    _get_request,
    _is_path_traversal,
    _isoformat,
    _make_alert,
    _parse_ts_str,
    _sort_with_ts,
    _ts,
    _url_decode,
    detect_account_creation,
    detect_account_deletion,
    detect_apache_attacks,
    detect_asrep_roasting,
    detect_attack_chain,
    detect_cloud_bruteforce,
    detect_cloud_persistence,
    detect_dns_tunneling,
    detect_event_log_cleared,
    detect_failure_then_success,
    detect_http_bruteforce,
    detect_impossible_travel,
    detect_kerberoasting,
    detect_large_data_exfiltration,
    detect_multi_account_failures,
    detect_port_scan,
    detect_powershell_execution,
    detect_privilege_escalation_ad,
    detect_s4u_abuse,
    detect_ssh_bruteforce,
    detect_sysmon_suspicious_process,
    detect_usb_insertion,
    detect_vpn_bruteforce,
    detect_web_recon,
    detect_whoami_execution,
    DEFAULT_DETECTION,
    run_all_detections,
)

from .mode import OperationMode, is_offline, is_live


def create_engine(mode: OperationMode = OperationMode.OFFLINE):
    """Create an engine instance appropriate for the operation mode.

    Offline mode returns an engine that only uses local, batch-oriented
    components. Live/hybrid mode returns an engine that also supports
    streaming detection and network ingestion.

    Args:
        mode: The operation mode (default: OFFLINE).

    Returns:
        A dict with engine components appropriate for the mode.
    """
    engine = {
        "mode": mode,
        "run_detection": run_all_detections,
        "is_offline": is_offline(mode),
        "is_live": is_live(mode),
    }

    if is_live(mode):
        # Live-mode components are imported lazily so offline mode never
        # touches network-dependent modules.
        try:
            from .streaming.detector import StreamingDetector
            engine["streaming_detector"] = StreamingDetector(mode=mode)
        except ImportError:
            # Streaming deps not installed — live mode will degrade gracefully
            engine["streaming_detector"] = None

    return engine


__all__ = [
    "_LOGIN_PATH",
    "_SCANNER_UA",
    "_SENSITIVE_FILES",
    "_Windows",
    "_build_evidence",
    "_det_id",
    "_ev_to_dict",
    "_field",
    "_get_request",
    "_is_path_traversal",
    "_isoformat",
    "_make_alert",
    "_parse_ts_str",
    "_sort_with_ts",
    "_ts",
    "_url_decode",
    "detect_account_creation",
    "detect_account_deletion",
    "detect_apache_attacks",
    "detect_asrep_roasting",
    "detect_attack_chain",
    "detect_cloud_bruteforce",
    "detect_cloud_persistence",
    "detect_dns_tunneling",
    "detect_event_log_cleared",
    "detect_failure_then_success",
    "detect_http_bruteforce",
    "detect_impossible_travel",
    "detect_kerberoasting",
    "detect_large_data_exfiltration",
    "detect_multi_account_failures",
    "detect_port_scan",
    "detect_powershell_execution",
    "detect_privilege_escalation_ad",
    "detect_s4u_abuse",
    "detect_ssh_bruteforce",
    "detect_sysmon_suspicious_process",
    "detect_usb_insertion",
    "detect_vpn_bruteforce",
    "detect_web_recon",
    "detect_whoami_execution",
    "DEFAULT_DETECTION",
    "run_all_detections",
    "create_engine",
]   
