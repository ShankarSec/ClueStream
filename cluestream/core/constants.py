"""
CLUESTREAM — Central Constants and Configuration
No magic strings outside this module.
"""

VERSION = "1.0.0"
PRODUCT = "CLUESTREAM"
# Report output policy (v4.0.0): JSON/HTML/TXT are always produced by default.
# PDF and DOCX are opt-in only and never written unless explicitly requested.
DEFAULT_REPORT_FORMATS = ["json", "html", "txt"]
OPTIONAL_REPORT_FORMATS = ["pdf", "docx"]
ALL_REPORT_FORMATS = DEFAULT_REPORT_FORMATS + OPTIONAL_REPORT_FORMATS
DESCRIPTION = "Offline & Live Security Investigation & Evidence Intelligence Platform"
BANNER_TAGLINE = "Offline & Live Security Investigation & Evidence Intelligence"
SCHEMA_VERSION = "2.0"
# All human-facing outputs must state the epistemic status of ATT&CK mappings.
MITRE_ATTACK_VERSION = "14.1"
MITRE_PROVENANCE_NOTE = (
    "MITRE ATT&CK technique mappings are INFERRED from alert types and the "
    "available evidence; reference: MITRE ATT&CK Enterprise v14.1 (pinned, "
    "offline). A mapping does not prove that the technique was used."
)

# ─── Severity Levels ────────────────────────────────────────────────────────
SEVERITY_LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
# v4.0.0: INFORMATIONAL is the canonical name of the lowest tier. 'INFO' is kept as the
# emitted short code for backward compatibility with existing reports and tests.
INFORMATIONAL = "INFO"
SEVERITY_ALIASES = {"INFORMATIONAL": "INFO", "INFORMATION": "INFO", "INFO": "INFO"}
SEVERITY_RANK   = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "INFORMATIONAL": 1, "UNKNOWN": 0}
SEVERITY_COLORS = {
    "CRITICAL": "#ff4757",
    "HIGH":     "#ff6b35",
    "MEDIUM":   "#ffd32a",
    "LOW":      "#7bed9f",
    "INFO":     "#70a1ff",
    "UNKNOWN":  "#747d8c",
}

# ─── Incident Priority ───────────────────────────────────────────────────────
PRIORITY_LEVELS = ["P1", "P2", "P3", "P4"]
PRIORITY_RANK   = {"P1": 4, "P2": 3, "P3": 2, "P4": 1}
PRIORITY_COLORS = {
    "P1": "#ff4757",
    "P2": "#ff6b35",
    "P3": "#ffd32a",
    "P4": "#7bed9f",
}

# ─── IOC Categories ──────────────────────────────────────────────────────────
IOC_CATEGORIES = [
    ("ip_addresses",    "IP Addresses"),
    ("domains",         "Domains"),
    ("urls",            "URLs"),
    ("usernames",       "Usernames"),
    ("emails",          "Email Addresses"),
    ("md5_hashes",      "MD5 Hashes"),
    ("sha1_hashes",     "SHA1 Hashes"),
    ("sha256_hashes",   "SHA256 Hashes"),
    ("windows_paths",   "Windows Paths"),
    ("registry_keys",   "Registry Keys"),
    ("hostnames",       "Hostnames"),
    ("ports",           "Ports"),
    ("processes",       "Processes"),
    ("filenames",       "Filenames"),
]

# ─── MITRE ATT&CK Tactics (ordered) ─────────────────────────────────────────
MITRE_TACTICS = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

# ─── Attack Chain Stages ─────────────────────────────────────────────────────
ATTACK_CHAIN_STAGES = [
    "Reconnaissance",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Exfiltration",
    "Impact",
]

ATTACK_CHAIN_STAGE_SHORT = {
    "Reconnaissance":       "RECON",
    "Initial Access":       "INIT_ACCESS",
    "Execution":            "EXEC",
    "Persistence":          "PERSIST",
    "Privilege Escalation": "PRIVESC",
    "Credential Access":    "CRED_ACCESS",
    "Discovery":            "DISCOVERY",
    "Lateral Movement":     "LATERAL",
    "Collection":           "COLLECT",
    "Exfiltration":         "EXFIL",
    "Impact":               "IMPACT",
}

# ─── Supported File Extensions ───────────────────────────────────────────────
# Keep in sync with cluestream.ingestion.SUPPORTED_EXT (the discovery allow-list).
# AUD-ING-01: .jsonl, .pcap, .pcapng and .7z were missing here even though the
# ingestion layer supports them; consumers reading this constant were misled.
SUPPORTED_EXTENSIONS = {
    ".log", ".txt", ".json", ".jsonl", ".ndjson", ".csv",
    ".xml", ".syslog", ".tsv", ".gz", ".zip", ".evtx", ".pcap", ".pcapng", ".7z",
}

# ─── Report Formats ──────────────────────────────────────────────────────────
REPORT_FORMATS = ALL_REPORT_FORMATS

# ─── Evidence Sentinel Values ────────────────────────────────────────────────
EVIDENCE_UNKNOWN              = "Unknown"
EVIDENCE_INSUFFICIENT         = "Insufficient Evidence"
EVIDENCE_NOT_AVAILABLE        = "Not Available"
EVIDENCE_NOT_OBSERVED         = "Not Observed"

# ─── Confidence Thresholds ───────────────────────────────────────────────────
CONFIDENCE_HIGH   = 75
CONFIDENCE_MEDIUM = 45
CONFIDENCE_LOW    = 20
