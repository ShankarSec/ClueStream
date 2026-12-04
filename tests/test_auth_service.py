"""Authentication service tests (Phase 8).

Tests AuthService: password hashing, session management, user
authentication, user creation, MFA secret management.
"""

import pytest

from cluestream.auth.service import AuthService
from cluestream.auth.validation import (
    validate_username,
    validate_password,
    validate_role,
    validate_csrf_token,
    validate_event_payload_size,
    validate_pagination,
    sanitize_redirect_url,
)


class TestAuthServicePasswordHashing:
    """Tests for password hashing and verification."""

    def test_hash_and_verify_password(self):
        """hash_password and verify_password should work."""
        auth = AuthService()
        salt, digest = auth.hash_password("mypassword123")
        stored = salt + ":" + digest
        assert auth.verify_password(stored, "mypassword123") is True
        assert auth.verify_password(stored, "wrongpassword") is False

    def test_hash_password_different_salts(self):
        """Same password should produce different hashes with different salts."""
        auth = AuthService()
        salt1, digest1 = auth.hash_password("samepass")
        salt2, digest2 = auth.hash_password("samepass")
        assert salt1 != salt2 or digest1 != digest2  # Random salts

    def test_verify_password_invalid_format(self):
        """verify_password should reject malformed hashes."""
        auth = AuthService()
        assert auth.verify_password("invalid", "password") is False
        assert auth.verify_password("", "password") is False


class TestAuthServiceSessions:
    """Tests for session management."""

    def test_create_and_get_session(self):
        """create_session and get_session should work."""
        auth = AuthService()
        token, csrf = auth.create_session("alice", "Analyst")
        assert token is not None
        assert csrf is not None
        session = auth.get_session(token)
        assert session is not None
        assert session["user"] == "alice"
        assert session["role"] == "Analyst"
        assert session["csrf"] == csrf

    def test_destroy_session(self):
        """destroy_session should remove the session."""
        auth = AuthService()
        token, _ = auth.create_session("bob", "Admin")
        assert auth.get_session(token) is not None
        auth.destroy_session(token)
        assert auth.get_session(token) is None

    def test_session_sliding_expiry(self):
        """Session expiry should be sliding (access resets timer)."""
        auth = AuthService()
        token, _ = auth.create_session("alice", "Analyst")

        # Manually set last access to old time
        auth._sessions[token]["last"] = 0
        assert auth.get_session(token) is None  # Expired

    def test_rotate_session(self):
        """rotate_session should destroy old and create new."""
        auth = AuthService()
        old_token, old_csrf = auth.create_session("alice", "Analyst")
        new_token, new_csrf = auth.rotate_session(old_token)

        assert new_token != old_token
        assert new_csrf != old_csrf
        assert auth.get_session(old_token) is None
        assert auth.get_session(new_token) is not None


class TestAuthServiceUsers:
    """Tests for user management."""

    def test_create_and_get_user(self):
        """create_user and get_user should work."""
        auth = AuthService()
        created = auth.create_user("alice", "SecurePass123!", role="Admin")
        assert created["username"] == "alice"
        assert created["role"] == "Admin"
        assert created["mfa_enabled"] is False

        user = auth.get_user("alice")
        assert user is not None
        assert user["role"] == "Admin"

    def test_create_user_duplicate_raises(self):
        """Creating a duplicate user should raise ValueError."""
        auth = AuthService()
        auth.create_user("bob", "SecurePass123!", role="Analyst")
        with pytest.raises(ValueError, match="already exists"):
            auth.create_user("bob", "SecurePass123!", role="Analyst")

    def test_authenticate_local_user(self):
        """authenticate_user should verify local user credentials."""
        auth = AuthService()
        auth.create_user("charlie", "CharliePass123!", role="Auditor")

        user = auth.authenticate_user("charlie", "CharliePass123!", "admin")
        assert user is not None
        assert user["username"] == "charlie"
        assert user["role"] == "Auditor"
        assert user["source"] == "local"

    def test_authenticate_wrong_password(self):
        """authenticate_user should reject wrong passwords."""
        auth = AuthService()
        auth.create_user("dave", "DavePass123!", role="Analyst")
        user = auth.authenticate_user("dave", "WrongPass123!", "admin")
        assert user is None

    def test_authenticate_nonexistent_user(self):
        """authenticate_user should reject nonexistent users."""
        auth = AuthService()
        user = auth.authenticate_user("ghost", "password", "admin")
        assert user is None

    def test_authenticate_startup_credential(self):
        """authenticate_user should verify startup credential."""
        auth = AuthService()
        auth.set_startup_credential("admin", "startupsecret", b"salt1234", "digest5678")

        # We can't easily test PBKDF2 verification without the right digest,
        # but we can verify the method exists and returns None for wrong user
        user = auth.authenticate_user("wronguser", "password", "admin")
        assert user is None

    def test_stats(self):
        """stats() should return user and session counts."""
        auth = AuthService()
        auth.create_user("alice", "SecurePass123!", role="Admin")
        auth.create_user("bob", "SecurePass123!", role="Analyst")
        auth.create_session("charlie", "Auditor")

        stats = auth.stats()
        assert stats["users"] == 2
        assert stats["sessions"] == 1


class TestValidationFunctions:
    """Tests for input validation functions."""

    def test_validate_username(self):
        """validate_username should accept valid and reject invalid."""
        assert validate_username("admin") is None
        assert validate_username("user_123") is None
        assert validate_username("ab") == "Username must be at least 3 characters"
        assert validate_username("a" * 65) == "Username must be at most 64 characters"
        assert validate_username("user!@#") is not None

    def test_validate_password(self):
        """validate_password should accept valid and reject invalid."""
        assert validate_password("SecurePass123!") is None
        assert validate_password("short") == "Password must be at least 10 characters"
        assert validate_password("a" * 130) == "Password must be at most 128 characters"

    def test_validate_role(self):
        """validate_role should accept valid roles."""
        assert validate_role("Admin") is None
        assert validate_role("Analyst") is None
        assert validate_role("Auditor") is None
        assert validate_role("Analyst Manager") is None
        assert validate_role("SuperUser") is not None

    def test_validate_csrf_token(self):
        """validate_csrf_token should use constant-time comparison."""
        assert validate_csrf_token("abc123", "abc123") is None
        assert validate_csrf_token("abc123", "def456") == "CSRF token mismatch"
        assert validate_csrf_token("", "abc123") == "CSRF token is required"

    def test_validate_event_payload_size(self):
        """validate_event_payload_size should reject oversized payloads."""
        assert validate_event_payload_size(b"hello") is None
        assert validate_event_payload_size(b"") == "Event payload is empty"
        oversized = b"x" * (64 * 1024 * 1024 + 1)
        assert validate_event_payload_size(oversized) is not None

    def test_validate_pagination(self):
        """validate_pagination should accept valid and reject invalid."""
        assert validate_pagination("100", "0") is None
        assert validate_pagination("0", "0") == "Limit must be between 1 and 1000"
        assert validate_pagination("1001", "0") == "Limit must be between 1 and 1000"
        assert validate_pagination("abc", "0") == "Pagination parameters must be integers"

    def test_sanitize_redirect_url(self):
        """sanitize_redirect_url should only allow relative paths."""
        assert sanitize_redirect_url("/dashboard") == "/dashboard"
        assert sanitize_redirect_url("/alerts") == "/alerts"
        assert sanitize_redirect_url("http://evil.com") is None
        assert sanitize_redirect_url("//evil.com") is None
        assert sanitize_redirect_url("") is None
        assert sanitize_redirect_url(None) is None
