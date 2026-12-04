"""Input validation for network-facing endpoints (Phase 2 security hardening).

All functions are pure: they take input, return either ``None`` (valid) or an
error message string (invalid). They never perform I/O, never import network
modules, and are safe to call from both offline and live code paths.

Consumers:
    * cluestream.web.server — login, upload, user creation, MFA endpoints
    * cluestream.api.* — REST API request validation (future phases)
"""
from __future__ import annotations

import re
from typing import Optional

__all__ = [
    "MAX_USERNAME_LENGTH",
    "MAX_PASSWORD_LENGTH",
    "MAX_IP_LENGTH",
    "MAX_FILENAME_LENGTH",
    "MAX_BODY_BYTES",
    "USERNAME_RE",
    "PASSWORD_MIN_LENGTH",
    "validate_username",
    "validate_password",
    "validate_ip_address",
    "validate_filename",
    "validate_event_payload_size",
    "validate_csrf_token",
    "validate_role",
]

# ── Constants ────────────────────────────────────────────────────────────────

MAX_USERNAME_LENGTH = 64
MAX_PASSWORD_LENGTH = 128
MAX_IP_LENGTH = 45  # IPv6 max string length
MAX_FILENAME_LENGTH = 255
MAX_BODY_BYTES = 64 * 1024 * 1024  # 64 MB
PASSWORD_MIN_LENGTH = 10

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")
ROLE_RE = re.compile(r"^(Admin|Analyst Manager|Analyst|Auditor)$")
IPV4_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
)
# Matches full or compressed IPv6 addresses (including :: shorthand)
IPV6_RE = re.compile(
    r"^(?:(?:[0-9a-fA-F]{1,4}:){1,7}[0-9a-fA-F]{1,4}|"
    r"::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}|"
    r"[0-9a-fA-F]{1,4}::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}|"
    r"[0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4}::(?:[0-9a-fA-F]{1,4}:){0,4}[0-9a-fA-F]{1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){2}(?:[0-9a-fA-F]{1,4}:){0,3}[0-9a-fA-F]{1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){3}(?:[0-9a-fA-F]{1,4}:){0,2}[0-9a-fA-F]{1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){4}(?:[0-9a-fA-F]{1,4}:){0,1}[0-9a-fA-F]{1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){5}(?:[0-9a-fA-F]{1,4}:){0}[0-9a-fA-F]{1,4}|"
    r"[0-9a-fA-F]{1,4}::|"
    r"::)$"
)


# ── Validators ───────────────────────────────────────────────────────────────

def validate_username(value: str) -> Optional[str]:
    """Validate a username. Returns ``None`` if valid, error string otherwise."""
    if not value or not isinstance(value, str):
        return "Username is required"
    value = value.strip()
    if len(value) < 3:
        return "Username must be at least 3 characters"
    if len(value) > MAX_USERNAME_LENGTH:
        return f"Username must be at most {MAX_USERNAME_LENGTH} characters"
    if not USERNAME_RE.fullmatch(value):
        return (
            "Username may only contain letters, digits, dot, underscore, hyphen"
        )
    return None


def validate_password(value: str) -> Optional[str]:
    """Validate a password. Returns ``None`` if valid, error string otherwise."""
    if not value or not isinstance(value, str):
        return "Password is required"
    if len(value) < PASSWORD_MIN_LENGTH:
        return f"Password must be at least {PASSWORD_MIN_LENGTH} characters"
    if len(value) > MAX_PASSWORD_LENGTH:
        return f"Password must be at most {MAX_PASSWORD_LENGTH} characters"
    return None


def validate_ip_address(value: str) -> Optional[str]:
    """Validate an IPv4 or IPv6 address string."""
    if not value or not isinstance(value, str):
        return "IP address is required"
    if len(value) > MAX_IP_LENGTH:
        return "IP address too long"
    if IPV4_RE.match(value) or IPV6_RE.match(value):
        return None
    return "Invalid IP address format"


def validate_filename(value: str) -> Optional[str]:
    """Validate an uploaded filename.

    Rejects path traversal, null bytes, and control characters.
    """
    if not value or not isinstance(value, str):
        return "Filename is required"
    if len(value) > MAX_FILENAME_LENGTH:
        return f"Filename must be at most {MAX_FILENAME_LENGTH} characters"
    if "\x00" in value:
        return "Filename contains null byte"
    if any(ord(c) < 32 for c in value):
        return "Filename contains control characters"
    if ".." in value.split("/"):
        return "Path traversal detected in filename"
    if "\\.." in value or value.endswith("\\."):
        return "Path traversal detected in filename"
    # Reject absolute paths
    if value.startswith("/") or value.startswith("\\"):
        return "Absolute paths are not allowed"
    # Reject reserved names on Windows and POSIX
    reserved = {
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4",
        "LPT1", "LPT2", "LPT3", "LPT4",
    }
    stem = value.split(".")[0].upper()
    if stem in reserved:
        return "Filename uses a reserved device name"
    return None


def validate_event_payload_size(data: bytes) -> Optional[str]:
    """Validate the size of an incoming event payload."""
    if not isinstance(data, (bytes, bytearray)):
        return "Event payload must be bytes"
    if len(data) == 0:
        return "Event payload is empty"
    if len(data) > MAX_BODY_BYTES:
        return (
            f"Event payload too large: {len(data)} bytes "
            f"(max {MAX_BODY_BYTES})"
        )
    return None


def validate_csrf_token(
    supplied: str, expected: str
) -> Optional[str]:
    """Validate a CSRF token using constant-time comparison.

    Returns ``None`` if valid, error string otherwise.
    """
    import hmac

    if not supplied or not expected:
        return "CSRF token is required"
    if not hmac.compare_digest(str(supplied), str(expected)):
        return "CSRF token mismatch"
    return None


def validate_role(value: str) -> Optional[str]:
    """Validate a user role name."""
    if not value or not isinstance(value, str):
        return "Role is required"
    value = value.strip()
    if not ROLE_RE.fullmatch(value):
        return (
            "Role must be one of: Admin, Analyst Manager, Analyst, Auditor"
        )
    return None


def validate_pagination(limit: str, offset: str) -> Optional[str]:
    """Validate pagination query parameters."""
    try:
        limit_int = int(limit) if limit is not None else 100
        offset_int = int(offset) if offset is not None else 0
    except (TypeError, ValueError):
        return "Pagination parameters must be integers"
    if limit_int < 1 or limit_int > 1000:
        return "Limit must be between 1 and 1000"
    if offset_int < 0:
        return "Offset must be >= 0"
    return None


def sanitize_redirect_url(value: Optional[str]) -> Optional[str]:
    """Sanitize a redirect URL. Returns None if unsafe."""
    if not value:
        return None
    # Only allow relative paths starting with /
    if not value.startswith("/"):
        return None
    # Reject protocol-relative URLs
    if value.startswith("//"):
        return None
    # Reject any scheme
    if "://" in value:
        return None
    # Reject null bytes
    if "\x00" in value:
        return None
    return value


__all__.extend([
    "validate_pagination",
    "sanitize_redirect_url",
])
