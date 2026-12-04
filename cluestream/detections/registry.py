"""Detection engine registry and dispatch."""
from __future__ import annotations

import logging
from typing import Dict, List, Optional

from .authentication import (
    detect_account_creation,
    detect_account_deletion,
    detect_failure_then_success,
    detect_impossible_travel,
    detect_multi_account_failures,
    detect_ssh_bruteforce,
    detect_vpn_bruteforce,
)
from .windows import (
    detect_event_log_cleared,
    detect_powershell_execution,
    detect_sysmon_suspicious_process,
    detect_usb_insertion,
    detect_whoami_execution,
)
from .active_directory import (
    detect_asrep_roasting,
    detect_kerberoasting,
    detect_privilege_escalation_ad,
    detect_s4u_abuse,
)
from .web import (
    detect_apache_attacks,
    detect_http_bruteforce,
    detect_web_recon,
)
from .network import (
    detect_large_data_exfiltration,
    detect_port_scan,
)
from .dns import (
    detect_dns_tunneling,
)
from .cloud import (
    detect_cloud_bruteforce,
    detect_cloud_persistence,
)
from .chain import (
    detect_attack_chain,
)
from .behavioral import detect_beaconing, detect_lateral_movement, detect_pass_the_hash
from .cloud_advanced import (
    detect_cloud_access_key_created,
    detect_cloud_console_login_from_new_location,
    detect_cloud_iam_policy_attachment,
    detect_cloud_instance_launched_from_unusual_image,
    detect_cloud_resource_deleted,
    detect_cloud_s3_public_bucket,
    detect_cloud_iam_policy_change,
    detect_cloud_storage_access_from_new_region,
    detect_dns_tunneling_enhanced,
    detect_kerberos_golden_ticket,
)
from .cloud_network import (
    detect_data_exfiltration_over_https,
    detect_wmi_remote_execution,
)
from .windows_advanced import (
    detect_lsass_dumping,
    detect_pass_the_hash_attempt,
    detect_powershell_encoded_command,
    detect_rdp_bruteforce,
    detect_scheduled_task_creation,
    detect_wmi_event_subscription,
)
from .extended import (
    detect_api_scraping,
    detect_db_attacks,
    detect_firewall_deny_burst,
    detect_mass_data_access,
    detect_mass_signup_abuse,
    detect_mfa_fatigue,
    detect_risky_admin_actions,
    detect_s3_exposure,
    detect_sensitive_path_probe,
    detect_suspicious_commands,
    detect_vendor_threats,
)

LOG = logging.getLogger(__name__)

DEFAULT_DETECTION = {
    "window_minutes": 10,
    "ssh_bruteforce": {"threshold": 4},
    "failure_then_success": {"threshold": 3},
    "multi_account": {"threshold": 3},
    "kerberoasting": {"threshold": 3},
    "asrep_roasting": {"repeat_threshold": 3, "window_minutes": 10},
    "web_recon": {"threshold": 10},
    "http_bruteforce": {"threshold": 10},
    "port_scan": {"threshold": 10, "window_minutes": 2},
    "dns_tunneling": {"threshold": 8, "window_minutes": 1},
    "cloud_bruteforce": {"threshold": 4},
    "vpn_bruteforce": {"threshold": 5},
    "attack_chain": {"window_minutes": 60},
    "mfa_fatigue": {"threshold": 3, "window_minutes": 10},
    "firewall_deny_burst": {"threshold": 5, "window_minutes": 10},
    "mass_data_access": {"threshold": 3, "window_minutes": 10},
    "api_scraping": {"threshold": 15, "window_minutes": 2},
    "mass_signup": {"threshold": 20, "window_minutes": 10},
    "rdp_bruteforce": {"threshold": 5, "window_minutes": 10},
    "cloud_console_login": {"threshold": 2, "window_minutes": 60},
    "cloud_iam_policy_change": {"threshold": 1},
    "cloud_access_key_created": {"threshold": 1},
    "s3_exfiltration": {"threshold": 10, "window_minutes": 60},
    "dns_tunneling_enhanced": {"threshold": 20, "window_minutes": 5},
    "lsass_dumping": {"threshold": 1},
    "powershell_encoded_command": {"threshold": 1},
    "scheduled_task_created": {"threshold": 1},
    "wmi_event_subscription": {"threshold": 1},
    "pass_the_hash_attempt": {"threshold": 1},
    "wmi_remote_execution": {"threshold": 1},
}


def tw(name: str, default_window: int = None, det: Dict = None) -> Dict:
    """Build threshold/window kwargs for a detector from config."""
    sec = det.get(name, {}) if det else {}
    win = sec.get("window_minutes", default_window if default_window is not None else 10)
    win = max(float(win), 1 / 60)
    return {"threshold": int(sec.get("threshold", 1)), "window_minutes": int(win) if win.is_integer() else win}


def run_all_detections(events: list, window_minutes: Optional[int] = None,
                       detection: Optional[Dict] = None) -> List[Dict]:
    """
    Full analysis pipeline. Returns canonical AnalysisResult.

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
    det = {k: (dict(v) if isinstance(v, dict) else v) for k, v in DEFAULT_DETECTION.items()}
    for k, v in (detection or {}).items():
        if isinstance(v, dict) and isinstance(det.get(k), dict):
            det[k].update(v)
        else:
            det[k] = v
    base_window = int(window_minutes if window_minutes is not None else det["window_minutes"])

    all_alerts: List[Dict] = []
    half = max(base_window // 2, 1)
    detectors = [
        (detect_ssh_bruteforce, tw("ssh_bruteforce")),
        (detect_failure_then_success, tw("failure_then_success")),
        (detect_multi_account_failures, tw("multi_account")),
        (detect_account_creation, {}),
        (detect_account_deletion, {}),
        (detect_event_log_cleared, {}),
        (detect_whoami_execution, {}),
        (detect_powershell_execution, {}),
        (detect_kerberoasting, {"threshold": int(det["kerberoasting"]["threshold"])}),
        (detect_asrep_roasting, {
            "repeat_threshold": int((det.get("asrep_roasting") or {}).get("repeat_threshold", 3)),
            "window_minutes": int((det.get("asrep_roasting") or {}).get("window_minutes", 10)),
        }),
        (detect_privilege_escalation_ad, {}),
        (detect_s4u_abuse, {}),
        (detect_sysmon_suspicious_process, {}),
        (detect_apache_attacks, {}),
        (detect_web_recon, tw("web_recon", half)),
        (detect_http_bruteforce, tw("http_bruteforce", half)),
        (detect_port_scan, tw("port_scan")),
        (detect_dns_tunneling, tw("dns_tunneling")),
        (detect_cloud_bruteforce, tw("cloud_bruteforce")),
        (detect_cloud_persistence, {}),
        (detect_impossible_travel, {}),
        (detect_vpn_bruteforce, tw("vpn_bruteforce")),
        (detect_large_data_exfiltration, {}),
        (detect_usb_insertion, {}),
        (detect_vendor_threats, {}),
        (detect_mfa_fatigue, tw("mfa_fatigue")),
        (detect_firewall_deny_burst, tw("firewall_deny_burst")),
        (detect_risky_admin_actions, {}),
        (detect_mass_data_access, tw("mass_data_access")),
        (detect_db_attacks, {}),
        (detect_api_scraping, tw("api_scraping")),
        (detect_mass_signup_abuse, tw("mass_signup")),
        (detect_sensitive_path_probe, {}),
        (detect_s3_exposure, {}),
        (detect_suspicious_commands, {}),
        (detect_beaconing, {}),
        (detect_lateral_movement, {}),
        (detect_pass_the_hash, {}),
        # New Phase 2 detectors
        (detect_rdp_bruteforce, tw("rdp_bruteforce")),
        (detect_cloud_console_login_from_new_location, tw("cloud_console_login", half)),
        (detect_cloud_iam_policy_attachment, {}),
        (detect_cloud_access_key_created, {}),
        (detect_cloud_resource_deleted, {}),
        (detect_cloud_instance_launched_from_unusual_image, {}),
        (detect_cloud_storage_access_from_new_region, {}),
        (detect_cloud_s3_public_bucket, {}),
        (detect_cloud_iam_policy_change, {}),
        (detect_dns_tunneling_enhanced, tw("dns_tunneling_enhanced")),
        (detect_data_exfiltration_over_https, tw("data_exfiltration_https")),
        (detect_kerberos_golden_ticket, {}),
        (detect_lsass_dumping, {}),
        (detect_powershell_encoded_command, {}),
        (detect_scheduled_task_creation, {}),
        (detect_wmi_event_subscription, {}),
        (detect_pass_the_hash_attempt, {}),
        (detect_wmi_remote_execution, {}),
    ]

    for fn, kwargs in detectors:
        try:
            all_alerts.extend(fn(events, **kwargs))
        except MemoryError:
            raise
        except Exception:
            LOG.exception("detector %s failed", fn.__name__)

    # correlation runs last because it consumes the alerts produced above
    try:
        chain_cfg = det.get("attack_chain") or {}
        chain_window = chain_cfg.get("window_minutes", 60)
        if chain_window is not None:
            chain_window = int(chain_window)
        all_alerts.extend(detect_attack_chain(
            events, alerts=list(all_alerts), window_minutes=chain_window
        ))
    except Exception:
        LOG.exception("detector detect_attack_chain failed")

    return all_alerts
