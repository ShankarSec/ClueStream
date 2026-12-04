"""Multi-Factor Authentication (TOTP) for ClueStream (Phase 7).

Implements RFC 6238 time-based one-time passwords. Provides secret
generation, code generation, verification, and provisioning URI creation
for QR code scanning by authenticator apps.

Pure-Python implementation with no external dependencies.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import struct
import time
from typing import Optional

LOG = logging.getLogger(__name__)

__all__ = [
    "TOTP_INTERVAL",
    "TOTP_DIGITS",
    "MFAService",
]


TOTP_INTERVAL = 30  # seconds
TOTP_DIGITS = 6


class MFAService:
    """TOTP-based multi-factor authentication service.

    All methods are stateless (no storage). The caller is responsible for
    persisting and retrieving TOTP secrets via the AuthService or storage
    backend.
    """

    @staticmethod
    def generate_secret() -> str:
        """Generate a new random TOTP secret (base32-encoded, 160 bits)."""
        return base64.b32encode(secrets_token_bytes(20)).decode("ascii")

    @staticmethod
    def _b32decode(secret: str) -> bytes:
        """Decode a base32 secret, adding padding as needed."""
        secret = secret.strip().upper().replace(" ", "")
        remainder = len(secret) % 8
        if remainder:
            secret += "=" * (8 - remainder)
        return base64.b32decode(secret)

    @staticmethod
    def generate_code(
        secret: str,
        timestamp: Optional[int] = None,
    ) -> str:
        """Generate a TOTP code (6 digits) for the given secret at the given time.

        Args:
            secret: Base32-encoded TOTP secret.
            timestamp: Unix timestamp (defaults to current time).

        Returns:
            Zero-padded 6-digit code string.
        """
        if timestamp is None:
            timestamp = int(time.time())
        counter = timestamp // TOTP_INTERVAL
        msg = struct.pack(">Q", counter)
        key = MFAService._b32decode(secret)
        digest = hmac.new(key, msg, hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        truncated = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
        return f"{truncated % 10 ** TOTP_DIGITS:0{TOTP_DIGITS}d}"

    @staticmethod
    def verify_code(
        secret: str,
        code: str,
        window: int = 1,
    ) -> bool:
        """Verify a TOTP code with a small time window for clock drift.

        Args:
            secret: Base32-encoded TOTP secret.
            code: 6-digit code to verify.
            window: Number of 30-second intervals to check in each direction.

        Returns:
            True if the code is valid within the window.
        """
        if not code or not code.isdigit() or len(code) != TOTP_DIGITS:
            return False
        now = int(time.time())
        for offset in range(-window, window + 1):
            try:
                if MFAService.generate_code(secret, now + offset * TOTP_INTERVAL) == code:
                    return True
            except Exception:
                continue
        return False

    @staticmethod
    def get_provisioning_uri(
        secret: str,
        username: str,
        issuer: str = "ClueStream",
    ) -> str:
        """Create an otpauth:// TOTP provisioning URI for QR code scanning.

        Args:
            secret: Base32-encoded TOTP secret.
            username: User account name (will be URL-encoded).
            issuer: Service issuer name shown in authenticator apps.

        Returns:
            Provisioning URI string.
        """
        import urllib.parse
        encoded_user = urllib.parse.quote(username, safe="")
        encoded_issuer = urllib.parse.quote(issuer, safe="")
        return (
            f"otpauth://totp/{encoded_issuer}:{encoded_user}"
            f"?secret={secret}&issuer={encoded_issuer}"
        )


# Module-level convenience functions (for backward compatibility)
def totp_generate_secret() -> str:
    return MFAService.generate_secret()


def totp_generate_code(secret: str, timestamp: Optional[int] = None) -> str:
    return MFAService.generate_code(secret, timestamp)


def totp_verify_code(secret: str, code: str, window: int = 1) -> bool:
    return MFAService.verify_code(secret, code, window)


def get_provisioning_uri(secret: str, username: str, issuer: str = "ClueStream") -> str:
    return MFAService.get_provisioning_uri(secret, username, issuer)


# Local import to avoid circular dependency
from secrets import token_bytes as secrets_token_bytes  # noqa: E402

__all__.extend([
    "totp_generate_secret",
    "totp_generate_code",
    "totp_verify_code",
    "get_provisioning_uri",
])
