"""Multi-Factor Authentication (TOTP) tests (Phase 8).

Tests TOTP secret generation, code generation, verification, clock drift
tolerance, and provisioning URI creation.
"""
import time

from cluestream.auth.mfa import (
    MFAService,
    TOTP_INTERVAL,
    TOTP_DIGITS,
    totp_generate_secret,
    totp_generate_code,
    totp_verify_code,
    get_provisioning_uri,
)


class TestTOTPSecretGeneration:
    """Tests for TOTP secret generation."""

    def test_generate_secret_length(self):
        """Generated secret should be 32 base32 characters (20 bytes)."""
        secret = MFAService.generate_secret()
        assert len(secret) == 32
        assert all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for c in secret)

    def test_generate_secret_uniqueness(self):
        """Two generated secrets should be different."""
        s1 = MFAService.generate_secret()
        s2 = MFAService.generate_secret()
        assert s1 != s2

    def test_totp_generate_secret_convenience(self):
        """Module-level totp_generate_secret should work."""
        secret = totp_generate_secret()
        assert len(secret) == 32


class TestTOTPCodeGeneration:
    """Tests for TOTP code generation and verification."""

    def test_generate_code_format(self):
        """Generated code should be 6 digits."""
        secret = MFAService.generate_secret()
        code = MFAService.generate_code(secret)
        assert len(code) == TOTP_DIGITS
        assert code.isdigit()

    def test_verify_valid_code(self):
        """verify_code should accept a valid current code."""
        secret = MFAService.generate_secret()
        code = MFAService.generate_code(secret)
        assert MFAService.verify_code(secret, code) is True

    def test_verify_invalid_code(self):
        """verify_code should reject invalid codes."""
        secret = MFAService.generate_secret()
        assert MFAService.verify_code(secret, "000000") is False
        assert MFAService.verify_code(secret, "12345") is False  # Wrong length
        assert MFAService.verify_code(secret, "abcdef") is False  # Non-numeric
        assert MFAService.verify_code(secret, "") is False  # Empty

    def test_clock_drift_window(self):
        """verify_code should accept codes within the time window."""
        secret = MFAService.generate_secret()
        # Generate code for 1 interval ago
        past_code = MFAService.generate_code(secret, int(time.time()) - TOTP_INTERVAL)
        assert MFAService.verify_code(secret, past_code, window=1) is True
        # Generate code for 1 interval in the future
        future_code = MFAService.generate_code(secret, int(time.time()) + TOTP_INTERVAL)
        assert MFAService.verify_code(secret, future_code, window=1) is True

    def test_window_zero_rejects_drift(self):
        """window=0 should reject codes from adjacent intervals."""
        secret = MFAService.generate_secret()
        past_code = MFAService.generate_code(secret, int(time.time()) - TOTP_INTERVAL)
        assert MFAService.verify_code(secret, past_code, window=0) is False

    def test_totp_convenience_functions(self):
        """Module-level convenience functions should work."""
        secret = totp_generate_secret()
        code = totp_generate_code(secret)
        assert totp_verify_code(secret, code) is True
        assert totp_verify_code(secret, "000000") is False


class TestProvisioningURI:
    """Tests for TOTP provisioning URI creation."""

    def test_provisioning_uri_format(self):
        """Provisioning URI should be a valid otpauth:// URL."""
        secret = MFAService.generate_secret()
        uri = MFAService.get_provisioning_uri(secret, "alice", "ClueStream")
        assert uri.startswith("otpauth://totp/")
        assert "alice" in uri
        assert "ClueStream" in uri
        assert f"secret={secret}" in uri
        assert "issuer=ClueStream" in uri

    def test_provisioning_uri_convenience(self):
        """Module-level get_provisioning_uri should work."""
        secret = MFAService.generate_secret()
        uri = get_provisioning_uri(secret, "bob", "TestIssuer")
        assert uri.startswith("otpauth://totp/")
        assert "bob" in uri
        assert "TestIssuer" in uri

    def test_provisioning_uri_special_chars(self):
        """Provisioning URI should handle special characters in username."""
        secret = MFAService.generate_secret()
        uri = MFAService.get_provisioning_uri(secret, "user@domain.com", "My Corp")
        assert "user%40domain.com" in uri  # @ should be URL-encoded
        assert "My%20Corp" in uri  # Space should be URL-encoded


class TestMFAServiceIntegration:
    """Integration tests for MFA with AuthService."""

    def test_mfa_secret_set_and_get(self, tmp_path):
        """AuthService should store and retrieve MFA secrets."""
        from cluestream.auth.service import AuthService
        auth = AuthService()
        auth.create_user("alice", "SecurePass123!", role="Admin")

        secret = MFAService.generate_secret()
        ok = auth.set_mfa_secret("alice", secret)
        assert ok is True
        assert auth.get_mfa_secret("alice") == secret

    def test_mfa_secret_nonexistent_user(self):
        """set_mfa_secret for nonexistent user should return False."""
        from cluestream.auth.service import AuthService
        auth = AuthService()
        ok = auth.set_mfa_secret("ghost", "secret123")
        assert ok is False
        assert auth.get_mfa_secret("ghost") is None
