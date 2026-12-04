"""Severity classification for CLUESTREAM alerts."""

# ------------------------------------------------------------------
# Per-alert-type severity defaults
# ------------------------------------------------------------------

_SEVERITY_DEFAULTS = {
    # Authentication attacks
    "AUTH_BRUTE_FORCE": "MEDIUM",
    "AUTH_FAILURES_THEN_SUCCESS": "HIGH",
    "MULTI_ACCOUNT_FAILURES": "MEDIUM",
    "HTTP_BRUTE_FORCE": "MEDIUM",
    "VPN_BRUTE_FORCE": "MEDIUM",
    "CLOUD_BRUTE_FORCE": "MEDIUM",
    "IMPOSSIBLE_TRAVEL": "HIGH",

    # Account manipulation
    "ACCOUNT_CREATED": "MEDIUM",
    "ACCOUNT_DELETED": "MEDIUM",

    # Defense evasion
    "EVENT_LOG_CLEARED": "HIGH",

    # Recon / discovery
    "PORT_SCAN": "MEDIUM",
    "WEB_RECONNAISSANCE": "MEDIUM",
    "WHOAMI_EXECUTION": "LOW",

    # Execution
    "POWERSHELL_EXECUTION": "LOW",
    "SYSMON_SUSPICIOUS_PROCESS": "HIGH",

    # Web application attacks
    "DIRECTORY_TRAVERSAL": "HIGH",
    "SQL_INJECTION": "HIGH",
    "COMMAND_INJECTION": "CRITICAL",
    "WEBSHELL": "CRITICAL",

    # Lateral movement / AD
    "KERBEROASTING": "HIGH",
    "ASREP_ROASTING": "HIGH",
    "AD_PRIVILEGE_ESCALATION": "CRITICAL",
    "S4U_ABUSE": "HIGH",

    # Cloud
    "CLOUD_PERSISTENCE": "CRITICAL",

    # Data / exfiltration / other
    "LARGE_DATA_EXFIL": "HIGH",
    "DNS_TUNNELING": "HIGH",
    "USB_INSERTION": "LOW",
    "ATTACK_CHAIN": "CRITICAL",
}

# ------------------------------------------------------------------
# Severity boost table — certain conditions bump the base severity
# ------------------------------------------------------------------

_SEVERITY_BOOST = {
    # CLUESTREAM fix (AUD-DET-01): AUTH_FAILURES_THEN_SUCCESS already defaults to HIGH.
    # Applying the legacy boost on top produced CRITICAL, inflating a P2 finding to the top tier.
    # Keep the base severity (HIGH) and do not double-escalate.

    # Multiple-account or multi-vector brute-force bumps
    "MULTI_ACCOUNT_FAILURES": 1,
    "HTTP_BRUTE_FORCE": 1,
    "VPN_BRUTE_FORCE": 1,
    "CLOUD_BRUTE_FORCE": 1,
}

_SEVERITY_LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _boost_severity(alert_type, base_severity, context=None):
    """Optionally boost one level for certain high-risk combinations."""
    boosted = _SEVERITY_DEFAULTS.get(alert_type, base_severity)

    boost = _SEVERITY_BOOST.get(alert_type, 0)
    if isinstance(context, dict) and context.get("multi_vector"):
        boost = max(boost, 1)

    idx = _SEVERITY_LEVELS.index(boosted) if boosted in _SEVERITY_LEVELS else 0
    idx = min(idx + boost, len(_SEVERITY_LEVELS) - 1)
    return _SEVERITY_LEVELS[idx]


def calculate_severity(alert_type, context=None):
    """
    Return a severity string for any alert type CLUESTREAM detects.

    Parameters
    ----------
    alert_type : str
        One of the alert_type values emitted by detector.py.
    context : dict, optional
        Extra metadata that may influence severity, e.g.
        {"failed_attempts": 12, "multi_vector": True}.

    Returns
    -------
    str
        One of "LOW", "MEDIUM", "HIGH", "CRITICAL".
    """
    if context is None:
        context = {}

    base = _SEVERITY_DEFAULTS.get(alert_type, "MEDIUM")
    # Explicit count-based escalation for authentication pressure.
    if alert_type in {"AUTH_BRUTE_FORCE", "HTTP_BRUTE_FORCE", "VPN_BRUTE_FORCE", "CLOUD_BRUTE_FORCE"}:
        attempts = context.get("failed_attempts", 0) if isinstance(context, dict) else 0
        if attempts >= 20:
            return "CRITICAL"
        if attempts >= 10:
            return "HIGH"
    return _boost_severity(alert_type, base, context)


def severity_rank(severity):
    """Return a numeric rank for comparison (CRITICAL=4, LOW=1)."""
    return _SEVERITY_LEVELS.index(severity) if severity in _SEVERITY_LEVELS else 0
