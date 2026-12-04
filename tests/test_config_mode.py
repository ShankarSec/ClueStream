"""Configuration mode tests (Phase 8).

Tests the dual-mode configuration system: offline/live/hybrid modes,
mode validation, and mode-specific settings.
"""

import pytest

from cluestream.config import load_config, ConfigError, DEFAULT_CONFIG
from cluestream.mode import OperationMode, detect_mode, is_offline, is_live


class TestModeDetection:
    """Test OperationMode detection from string and environment."""

    def test_detect_mode_offline_default(self):
        """Default mode (no arg, no env) should be OFFLINE."""
        mode = detect_mode(None)
        assert mode == OperationMode.OFFLINE

    def test_detect_mode_offline_explicit(self):
        """Explicit 'offline' string should return OFFLINE."""
        mode = detect_mode("offline")
        assert mode == OperationMode.OFFLINE

    def test_detect_mode_live(self):
        """'live' string should return LIVE."""
        mode = detect_mode("live")
        assert mode == OperationMode.LIVE

    def test_detect_mode_hybrid(self):
        """'hybrid' string should return HYBRID."""
        mode = detect_mode("hybrid")
        assert mode == OperationMode.HYBRID

    def test_detect_mode_case_insensitive(self):
        """Mode detection should be case-insensitive."""
        assert detect_mode("LIVE") == OperationMode.LIVE
        assert detect_mode("Live") == OperationMode.LIVE
        assert detect_mode("Hybrid") == OperationMode.HYBRID

    def test_detect_mode_invalid_raises(self):
        """Invalid mode string should raise ValueError."""
        with pytest.raises(ValueError, match="Invalid operation mode"):
            detect_mode("invalid_mode")

    def test_detect_mode_env_variable(self, monkeypatch):
        """CLUESTREAM_MODE environment variable should be respected."""
        monkeypatch.setenv("CLUESTREAM_MODE", "live")
        mode = detect_mode(None)
        assert mode == OperationMode.LIVE
        monkeypatch.delenv("CLUESTREAM_MODE", raising=False)

    def test_detect_mode_env_overrides_default(self, monkeypatch):
        """Environment mode should override the offline default."""
        monkeypatch.setenv("CLUESTREAM_MODE", "hybrid")
        mode = detect_mode(None)
        assert mode == OperationMode.HYBRID
        monkeypatch.delenv("CLUESTREAM_MODE", raising=False)

    def test_is_offline(self):
        """is_offline should return True only for OFFLINE mode."""
        assert is_offline(OperationMode.OFFLINE) is True
        assert is_offline(OperationMode.LIVE) is False
        assert is_offline(OperationMode.HYBRID) is False

    def test_is_live(self):
        """is_live should return True for LIVE and HYBRID."""
        assert is_live(OperationMode.OFFLINE) is False
        assert is_live(OperationMode.LIVE) is True
        assert is_live(OperationMode.HYBRID) is True


class TestModeConfigValidation:
    """Test mode configuration domain validation."""

    def test_default_config_has_mode_domain(self):
        """DEFAULT_CONFIG should include a 'mode' domain."""
        assert "mode" in DEFAULT_CONFIG
        assert DEFAULT_CONFIG["mode"]["name"] == "offline"

    def test_load_config_mode_valid(self, tmp_path):
        """Loading config with valid mode should succeed."""
        config_file = tmp_path / "config.yaml"
        config_file.write_text("mode:\n  name: live\n", encoding="utf-8")
        cfg = load_config(str(config_file))
        assert cfg["mode"]["name"] == "live"

    def test_load_config_mode_invalid_raises(self, tmp_path):
        """Loading config with invalid mode should raise ConfigError."""
        config_file = tmp_path / "config.yaml"
        config_file.write_text("mode:\n  name: invalid\n", encoding="utf-8")
        with pytest.raises(ConfigError, match="mode.name"):
            load_config(str(config_file))

    def test_load_config_mode_live_settings(self, tmp_path):
        """Live mode settings should be loadable."""
        config_file = tmp_path / "config.yaml"
        config_file.write_text(
            "mode:\n  name: hybrid\n  live_bind_port: 9090\n  live_rate_limit_requests: 50\n",
            encoding="utf-8",
        )
        cfg = load_config(str(config_file))
        assert cfg["mode"]["name"] == "hybrid"
        assert cfg["mode"]["live_bind_port"] == 9090
        assert cfg["mode"]["live_rate_limit_requests"] == 50

    def test_mode_name_must_be_string(self, tmp_path):
        """mode.name must be a string."""
        config_file = tmp_path / "config.yaml"
        config_file.write_text("mode:\n  name: 123\n", encoding="utf-8")
        with pytest.raises(ConfigError):
            load_config(str(config_file))

    def test_live_bind_port_must_be_positive(self, tmp_path):
        """live_bind_port must be a positive integer."""
        config_file = tmp_path / "config.yaml"
        config_file.write_text("mode:\n  live_bind_port: -1\n", encoding="utf-8")
        with pytest.raises(ConfigError):
            load_config(str(config_file))

    def test_live_storage_backend_valid_values(self, tmp_path):
        """live_storage_backend must be sqlite, postgresql, memory, or null."""
        for backend in ("sqlite", "postgresql", "memory"):
            config_file = tmp_path / "config.yaml"
            config_file.write_text(f"mode:\n  live_storage_backend: {backend}\n", encoding="utf-8")
            cfg = load_config(str(config_file))
            assert cfg["mode"]["live_storage_backend"] == backend

    def test_live_storage_backend_invalid_raises(self, tmp_path):
        """Invalid live_storage_backend should raise ConfigError."""
        config_file = tmp_path / "config.yaml"
        config_file.write_text("mode:\n  live_storage_backend: oracle\n", encoding="utf-8")
        with pytest.raises(ConfigError):
            load_config(str(config_file))
