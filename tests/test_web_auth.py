"""Web dashboard authentication tests."""
import json
from cluestream.web.server import WebConfig, build_server


def test_web_config_defaults():
    """WebConfig should have secure defaults."""
    config = WebConfig()
    assert config.host == "127.0.0.1"
    assert config.port == 8765
    assert config.username == "admin"


def test_web_config_custom_port():
    """Custom port should be honored."""
    config = WebConfig(port=9090)
    assert config.port == 9090


def test_dashboard_builds_without_error():
    """Dashboard server should build without crashing."""
    server, store, config = build_server()
    assert server is not None
    assert store is not None
    assert config is not None
    assert config.origin == "http://127.0.0.1:8765"
    server.server_close()


def test_credential_generation():
    """Credential should be generated at startup."""
    from cluestream.web.server import current_credential
    cred = current_credential()
    assert cred.username == "admin"
    assert len(cred.password) >= 20  # token_urlsafe(32) ~ 43 chars
    assert cred.salt is not None
    assert cred.digest is not None


def test_password_verify():
    """Password verification should work correctly."""
    from cluestream.web.server import current_credential
    cred = current_credential()
    assert cred.verify(cred.password) is True
    assert cred.verify("wrong_password") is False


def test_session_store_create():
    """Session store should create sessions with user and role."""
    from cluestream.web.server import SessionStore
    store = SessionStore()
    token, csrf = sessions_create = store.create("admin", role="Admin")
    assert token is not None
    assert csrf is not None
    session = store.get(token)
    assert session is not None
    assert session["user"] == "admin"
    assert session["role"] == "Admin"


def test_session_expiry():
    """Expired sessions should be rejected."""
    from cluestream.web.server import SessionStore
    import time
    store = SessionStore()
    token, csrf = store.create("admin", role="Analyst")
    # Manually expire the session
    store.sessions[token]["last"] = 0
    session = store.get(token)
    assert session is None  # Should be expired and removed


def test_mfa_secret_generation():
    """TOTP secret generation should work."""
    from cluestream.web.server import totp_generate_secret, totp_generate_code, totp_verify_code
    secret = totp_generate_secret()
    assert len(secret) == 32  # base32 of 20 bytes = 32 chars
    code = totp_generate_code(secret)
    assert len(code) == 6
    assert code.isdigit()
    assert totp_verify_code(secret, code) is True
    assert totp_verify_code(secret, "000000") is False


def test_rate_limiting():
    """Login rate limiting should block after threshold."""
    from cluestream.web.server import SessionStore
    store = SessionStore()
    ip = "10.0.0.99"
    for i in range(5):
        assert store.allow_login(ip) is True
        store.record_failure(ip)
    # After 5 failures, should be rate limited
    assert store.allow_login(ip) is False
