"""Authentication service for ClueStream (Phase 7).

Centralizes password hashing, session management, and user authentication
logic. Provides a clean interface for both the web dashboard and the REST API.

Thread-safe: all methods are safe for concurrent use by the HTTP server's
thread pool.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

LOG = logging.getLogger(__name__)

__all__ = [
    "PBKDF2_ROUNDS",
    "PASSWORD_ENTROPY_BYTES",
    "SESSION_IDLE_TIMEOUT",
    "AuthService",
]


# ── Constants ────────────────────────────────────────────────────────────────

PBKDF2_ROUNDS = 240_000
PASSWORD_ENTROPY_BYTES = 32
SESSION_IDLE_TIMEOUT = 30 * 60  # 30 minutes


# ── Auth service ─────────────────────────────────────────────────────────────

class AuthService:
    """Handles user authentication, password hashing, and session management.

    Designed to be shared between the web dashboard and REST API. All
    credentials are held in memory only (per-process) and never written to
    disk except for the user account store (salted PBKDF2 hashes).
    """

    def __init__(
        self,
        users_store: Optional[Dict[str, Any]] = None,
        sessions: Optional[Dict[str, Dict[str, Any]]] = None,
    ):
        self._users: Dict[str, Any] = users_store or {}
        self._sessions: Dict[str, Dict[str, Any]] = sessions or {}
        self._lock = __import__("threading").Lock()
        self._startup_credential: Optional[Tuple[str, str, bytes, str]] = None

    # ── Startup credential (single-user, per-startup) ──────────────────

    def set_startup_credential(
        self,
        username: str,
        password: str,
        salt: bytes,
        digest: str,
    ) -> None:
        """Record the per-startup admin credential (never written to disk)."""
        with self._lock:
            self._startup_credential = (username, password, salt, digest)

    def verify_startup_credential(self, username: str, password: str) -> bool:
        """Verify against the per-startup credential."""
        if self._startup_credential is None:
            return False
        stored_user, stored_password, salt, digest = self._startup_credential
        if username != stored_user:
            return False
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS
        ).hex()
        return hmac.compare_digest(actual, digest)

    # ── Local user accounts (persisted to state dir) ───────────────────

    def hash_password(
        self,
        password: str,
        salt: Optional[bytes] = None,
    ) -> Tuple[str, str]:
        """Hash a password with PBKDF2-SHA256. Returns (salt_hex, digest_hex)."""
        salt = salt or secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS
        ).hex()
        return salt.hex(), digest

    def verify_password(
        self,
        stored_hash: str,
        password: str,
    ) -> bool:
        """Verify a password against a stored PBKDF2 hash.

        ``stored_hash`` is expected in ``salt_hex:digest_hex`` format.
        """
        try:
            parts = stored_hash.split(":")
            if len(parts) == 2:
                salt = bytes.fromhex(parts[0])
                expected = parts[1]
            else:
                return False
        except (ValueError, AttributeError):
            return False
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS
        ).hex()
        return hmac.compare_digest(actual, expected)

    def authenticate_user(
        self,
        username: str,
        password: str,
        startup_username: str,
    ) -> Optional[Dict[str, Any]]:
        """Authenticate a user against startup credential or local store.

        Returns a user record dict on success, or None on failure.
        """
        # Try startup credential first (single-user admin)
        if username == startup_username and self.verify_startup_credential(username, password):
            return {
                "username": username,
                "role": "Admin",
                "source": "startup",
                "authenticated_at": datetime.now(timezone.utc).isoformat(),
            }

        # Try local user store
        with self._lock:
            record = self._users.get(username)
        if not isinstance(record, dict):
            return None
        try:
            salt = bytes.fromhex(str(record.get("salt", "")))
        except ValueError:
            return None
        expected = str(record.get("digest", ""))
        stored_hash = salt.hex() + ":" + expected
        if not self.verify_password(stored_hash, password):
            return None
        return {
            "username": username,
            "role": str(record.get("role", "Analyst")),
            "source": "local",
            "mfa_enabled": bool(record.get("mfa_secret")),
            "authenticated_at": datetime.now(timezone.utc).isoformat(),
        }

    # ── Session management ─────────────────────────────────────────────

    def create_session(
        self,
        username: str,
        role: str = "Analyst",
    ) -> Tuple[str, str]:
        """Create a new session. Returns (session_token, csrf_token)."""
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        now = time.time()
        session = {
            "user": username,
            "role": role,
            "csrf": csrf,
            "created": now,
            "last": now,
        }
        with self._lock:
            self._sessions[token] = session
        return token, csrf

    def get_session(
        self,
        token: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        """Retrieve a session by token. Returns None if expired or missing.

        Updates the session's last-access time on hit (sliding expiry).
        """
        if not token:
            return None
        with self._lock:
            session = self._sessions.get(token)
            if not session:
                return None
            if time.time() - session["last"] > SESSION_IDLE_TIMEOUT:
                self._sessions.pop(token, None)
                return None
            session["last"] = time.time()
            return dict(session)

    def destroy_session(self, token: Optional[str]) -> None:
        """Remove a session by token."""
        if not token:
            return
        with self._lock:
            self._sessions.pop(token, None)

    def rotate_session(self, old_token: Optional[str]) -> Tuple[str, str]:
        """Destroy the old session and create a new one (session fixation fix).

        Returns (new_session_token, new_csrf_token).
        """
        if old_token:
            self.destroy_session(old_token)
        # Create a new anonymous session; caller fills in user/role
        token, csrf = self.create_session("anonymous", "Analyst")
        return token, csrf

    # ── User management ────────────────────────────────────────────────

    def get_users(self) -> Dict[str, Any]:
        """Return a copy of the local user store."""
        with self._lock:
            return dict(self._users)

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        """Return a local user record by username, or None."""
        with self._lock:
            record = self._users.get(username)
            return dict(record) if isinstance(record, dict) else None

    def create_user(
        self,
        username: str,
        password: str,
        role: str = "Analyst",
        mfa_secret: Optional[str] = None,
    ) -> Dict[str, str]:
        """Create a new local user account.

        Raises ValueError if validation fails or the user already exists.
        """
        from .validation import validate_username, validate_password, validate_role

        user_err = validate_username(username)
        if user_err:
            raise ValueError(user_err)
        pass_err = validate_password(password)
        if pass_err:
            raise ValueError(pass_err)
        role_err = validate_role(role)
        if role_err:
            raise ValueError(role_err)

        username = username.strip()
        with self._lock:
            if username in self._users:
                raise ValueError("Username already exists")
            salt, digest = self.hash_password(password)
            created = datetime.now(timezone.utc).isoformat()
            user_record: Dict[str, str] = {
                "salt": salt,
                "digest": digest,
                "role": role[:32],
                "created": created,
            }
            if mfa_secret:
                user_record["mfa_secret"] = mfa_secret
            self._users[username] = user_record

        return {
            "username": username,
            "role": role[:32],
            "created": created,
            "mfa_enabled": bool(mfa_secret),
        }

    def set_mfa_secret(
        self,
        username: str,
        mfa_secret: str,
    ) -> bool:
        """Set the TOTP secret for a user. Returns True if user exists."""
        with self._lock:
            if username not in self._users:
                return False
            self._users[username]["mfa_secret"] = mfa_secret
        return True

    def get_mfa_secret(self, username: str) -> Optional[str]:
        """Return the TOTP secret for a user, or None."""
        with self._lock:
            record = self._users.get(username)
            if not isinstance(record, dict):
                return None
            return record.get("mfa_secret")

    def stats(self) -> Dict[str, int]:
        """Return authentication statistics."""
        with self._lock:
            return {
                "users": len(self._users),
                "sessions": len(self._sessions),
            }
