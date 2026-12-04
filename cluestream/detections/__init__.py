"""CLUESTREAM detection package (split from the former monolithic engine.py)."""
from __future__ import annotations

from ._common import (
    _build_evidence,
    _det_id,
    _ev_to_dict,
    _field,
    _isoformat,
    _make_alert,
    _parse_ts_str,
    _sort_with_ts,
    _ts,
    _who,
    _Windows,
)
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
    _LOGIN_PATH,
    _SCANNER_UA,
    _SENSITIVE_FILES,
    _get_request,
    _is_path_traversal,
    _url_decode,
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
    detect_cloud_resource_created_unusual,
    detect_cloud_storage_access_from_new_region,
    detect_dns_tunneling_enhanced,
    detect_kerberos_golden_ticket,
    detect_s3_exfiltration_pattern,
)
from .cloud_network import (
    detect_network_port_scan_stealth,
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
from .registry import DEFAULT_DETECTION, run_all_detections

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
    _make_alert,
    "_parse_ts_str",
    "_sort_with_ts",
    "_ts",
    "_url_decode",
    "detect_account_creation",
    "detect_account_deletion",
    "detect_apache_attacks",
    "detect_asrep_roasting",
    "detect_attack_chain",
    "detect_beaconing",
    "detect_cloud_access_key_created",
    "detect_cloud_bruteforce",
    "detect_cloud_console_login_from_new_location",
    "detect_cloud_iam_policy_attachment",
    "detect_cloud_instance_launched_from_unusual_image",
    "detect_cloud_persistence",
    "detect_cloud_resource_created_unusual",
    "detect_cloud_resource_deleted",
    "detect_cloud_s3_public_bucket",
    "detect_cloud_storage_access_from_new_region",
    "detect_dns_tunneling",
    "detect_dns_tunneling_enhanced",
    "detect_event_log_cleared",
    "detect_failure_then_success",
    "detect_http_bruteforce",
    "detect_impossible_travel",
    "detect_kerberoasting",
    "detect_kerberos_golden_ticket",
    "detect_large_data_exfiltration",
    "detect_lsass_dumping",
    "detect_multi_account_failures",
    "detect_network_port_scan_stealth",
    "detect_powershell_encoded_command",
    "detect_privilege_escalation_ad",
    "detect_rdp_bruteforce",
    "detect_s3_exfiltration_pattern",
    "detect_s4u_abuse",
    "detect_scheduled_task_creation",
    "detect_ssh_bruteforce",
    "detect_sysmon_suspicious_process",
    "detect_usb_insertion",
    "detect_vpn_bruteforce",
    "detect_web_recon",
    "detect_whoami_execution",
    "detect_wmi_event_subscription",
    "detect_wmi_remote_execution",
    "DEFAULT_DETECTION",
    "run_all_detections",
]
