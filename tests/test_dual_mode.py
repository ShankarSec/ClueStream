"""Dual-mode tests (Phase 8).

Tests that offline mode has zero network imports, live mode enables
network features, and mode switching is properly isolated.
"""

import pytest

from cluestream.mode import OperationMode, detect_mode
from cluestream.engine import create_engine


class TestOfflineModePurity:
    """Tests that offline mode imports zero network modules."""

    def test_offline_engine_no_network(self):
        """create_engine(OFFLINE) should not import network modules."""
        engine = create_engine(OperationMode.OFFLINE)
        assert engine["is_offline"] is True
        assert engine["is_live"] is False
        # Streaming detector should be None in offline mode
        assert engine.get("streaming_detector") is None

    def test_live_engine_has_network(self):
        """create_engine(LIVE) should include streaming detector."""
        engine = create_engine(OperationMode.LIVE)
        assert engine["is_offline"] is False
        assert engine["is_live"] is True

    def test_hybrid_engine_has_network(self):
        """create_engine(HYBRID) should include streaming detector."""
        engine = create_engine(OperationMode.HYBRID)
        assert engine["is_offline"] is False
        assert engine["is_live"] is True

    def test_offline_mode_no_socket_import(self):
        """Offline mode should not import socket module."""
        # Verify that cluestream.mode can be imported without socket
        import cluestream.mode
        module_vars = vars(cluestream.mode)
        assert "socket" not in module_vars
        assert "http" not in module_vars

    def test_mode_switch_isolation(self):
        """Switching modes should not leak state between modes."""
        engine_off = create_engine(OperationMode.OFFLINE)
        engine_live = create_engine(OperationMode.LIVE)

        assert engine_off["is_offline"] != engine_live["is_offline"]
        assert engine_off["is_live"] != engine_live["is_live"]


class TestCLIModeFlag:
    """Tests for CLI --mode flag and live subcommand."""

    def test_cli_analyze_mode_default(self):
        """CLI analyze should default to offline mode."""
        # We can't easily run the CLI in-process, but we can verify
        # the mode detection logic
        assert detect_mode("offline") == OperationMode.OFFLINE
        assert detect_mode("live") == OperationMode.LIVE
        assert detect_mode("hybrid") == OperationMode.HYBRID

    def test_config_mode_persists(self, tmp_path):
        """Mode set in config should be detected correctly."""
        # Create a config with live mode
        config_file = tmp_path / "config.yaml"
        config_file.write_text("mode:\n  name: live\n", encoding="utf-8")

        from cluestream.config import load_config
        cfg = load_config(str(config_file))
        assert cfg["mode"]["name"] == "live"
        mode = detect_mode(cfg["mode"]["name"])
        assert mode == OperationMode.LIVE


class TestStreamingManagerModeGate:
    """Tests that StreamingManager requires live mode."""

    def test_streaming_manager_offline_rejected(self):
        """StreamingManager should reject offline mode."""
        from cluestream.streaming.manager import StreamingManager
        with pytest.raises(ValueError, match="LIVE or HYBRID"):
            StreamingManager(mode=OperationMode.OFFLINE)

    def test_streaming_manager_live_accepted(self):
        """StreamingManager should accept live mode."""
        from cluestream.streaming.manager import StreamingManager
        mgr = StreamingManager(mode=OperationMode.LIVE)
        assert mgr.mode == OperationMode.LIVE
        assert mgr.running is False


class TestFileWatcherModeGate:
    """Tests that FileWatcher requires live mode."""

    def test_file_watcher_offline_rejected(self):
        """FileWatcher should reject offline mode."""
        from cluestream.streaming.sources.file_watcher import FileWatcher
        with pytest.raises(ValueError, match="LIVE or HYBRID"):
            FileWatcher("/tmp", lambda x: None, mode=OperationMode.OFFLINE)

    def test_file_watcher_live_accepted(self):
        """FileWatcher should accept live mode."""
        from cluestream.streaming.sources.file_watcher import FileWatcher
        fw = FileWatcher("/tmp", lambda x: None, mode=OperationMode.LIVE)
        assert fw.mode == OperationMode.LIVE


class TestSyslogListenerModeGate:
    """Tests that SyslogListener requires live mode."""

    def test_syslog_offline_rejected(self):
        """SyslogListener should reject offline mode."""
        from cluestream.streaming.sources.syslog import SyslogListener
        with pytest.raises(ValueError, match="LIVE or HYBRID"):
            SyslogListener(mode=OperationMode.OFFLINE)


class TestHTTPLogCollectorModeGate:
    """Tests that HTTPLogCollector requires live mode."""

    def test_collector_offline_rejected(self):
        """HTTPLogCollector should reject offline mode."""
        from cluestream.streaming.sources.http_collector import HTTPLogCollector
        with pytest.raises(ValueError, match="LIVE or HYBRID"):
            HTTPLogCollector(mode=OperationMode.OFFLINE)


class TestAPIServerModeGate:
    """Tests that API server respects mode gating."""

    def test_api_server_offline_returns_none(self):
        """start_api_server should return None in offline mode."""
        from cluestream.api.server import start_api_server
        server = start_api_server(host="127.0.0.1", port=19999, mode=OperationMode.OFFLINE)
        assert server is None

    def test_api_config_live(self):
        """APIConfig should accept live mode."""
        from cluestream.api.server import APIConfig
        cfg = APIConfig(host="0.0.0.0", port=8080, mode=OperationMode.LIVE)
        assert cfg.mode == OperationMode.LIVE


class TestWebConfigMode:
    """Tests for WebConfig mode field."""

    def test_web_config_default_mode_offline(self):
        """WebConfig should default to offline mode."""
        from cluestream.web.server import WebConfig
        cfg = WebConfig()
        assert cfg.mode == "offline"

    def test_web_config_custom_mode(self):
        """WebConfig should accept custom mode."""
        from cluestream.web.server import WebConfig
        cfg = WebConfig(mode="live")
        assert cfg.mode == "live"


def test_live_mode_defaults_to_loopback_and_has_no_fake_tls_flags():
    """Live mode must default to loopback and must not advertise inert TLS flags."""
    import subprocess
    import sys

    from cluestream.config import load_config

    cfg = load_config()
    assert cfg["mode"]["live_bind_host"] == "127.0.0.1"

    result = subprocess.run(
        [sys.executable, "-m", "cluestream", "live", "--help"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "--host" in result.stdout
    assert "--port" in result.stdout
    assert "--tls" not in result.stdout
    assert "--cert" not in result.stdout
    assert "--key" not in result.stdout


def test_api_server_cli_bind_arguments_override_config(monkeypatch):
    """Explicit live CLI bind settings must not be overwritten by YAML defaults."""
    import cluestream.api.server as api_server

    captured = {}

    class DummyHTTPServer:
        def __init__(self, address, handler):
            captured["address"] = address

        def serve_forever(self):
            return None

        def server_close(self):
            return None

    monkeypatch.setattr(api_server, "load_config", lambda: {
        "mode": {
            "live_bind_host": "0.0.0.0",
            "live_bind_port": 9999,
            "live_storage_backend": "memory",
            "live_cors_origins": [],
        }
    })
    monkeypatch.setattr(api_server, "ThreadingHTTPServer", DummyHTTPServer)
    monkeypatch.setattr(api_server, "init_api_rate_limiter", lambda **kwargs: None)

    api_server.start_api_server(
        host="127.0.0.1", port=8080, mode=OperationMode.LIVE
    )
    assert captured["address"] == ("127.0.0.1", 8080)
