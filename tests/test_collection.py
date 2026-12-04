"""Live log collection tests (Phase 1-3).

Covers config gating, token security, normalization entry points, the ingest
handler, result persistence, collector lifecycle wiring and HTTP auth.
"""
from __future__ import annotations

import http.client
import json
import socket
import time
from unittest.mock import MagicMock

import pytest

from cluestream.config import ConfigError, load_config
from cluestream.ingestion import LogParser
from cluestream.mode import OperationMode
from cluestream.api.storage import InMemoryStorage
from cluestream.api.handlers.analysis import handle_analyze
from cluestream.api.handlers.ingest import handle_ingest
from cluestream.api.handlers.status import handle_status
from cluestream.api.routes import ROUTES
from cluestream.streaming.manager import StreamingManager
from cluestream.streaming.sources.http_collector import (
    HTTPLogCollector,
    load_or_create_token,
)


@pytest.fixture(autouse=True)
def close_storages(monkeypatch):
    created = []
    original_init = InMemoryStorage.__init__

    def tracked_init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        created.append(self)

    monkeypatch.setattr(InMemoryStorage, "__init__", tracked_init)
    yield
    for storage in created:
        storage.close()


# ── Phase 0: configuration ────────────────────────────────────────────────────

class TestCollectorConfig:
    def test_defaults_are_disabled(self):
        cfg = load_config()
        assert cfg["collectors"]["enabled"] is False
        assert cfg["collectors"]["http"]["enabled"] is False
        assert cfg["collectors"]["http"]["host"] == "127.0.0.1"

    def test_enabled_http_requires_token_file(self, tmp_path):
        path = tmp_path / "config.yaml"
        path.write_text(
            "collectors:\n"
            "  enabled: true\n"
            "  http:\n"
            "    enabled: true\n"
            "    token_file: ''\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match="token_file is required"):
            load_config(str(path))

    def test_enabled_http_with_token_file_is_valid(self, tmp_path):
        path = tmp_path / "config.yaml"
        path.write_text(
            "collectors:\n"
            "  enabled: true\n"
            "  http:\n"
            "    enabled: true\n"
            "    token_file: './token'\n",
            encoding="utf-8",
        )
        cfg = load_config(str(path))
        assert cfg["collectors"]["http"]["token_file"] == "./token"

    def test_offline_config_stays_disabled(self):
        cfg = load_config("config_offline.yaml")
        assert cfg["collectors"]["enabled"] is False
        assert cfg["collectors"]["http"]["enabled"] is False


class TestCollectorToken:
    def test_token_created_with_private_permissions(self, tmp_path):
        path = tmp_path / "nested" / "collector.token"
        token = load_or_create_token(path)
        assert len(token) >= 32
        assert path.read_text(encoding="utf-8").strip() == token
        assert (path.stat().st_mode & 0o777) == 0o600

    def test_token_is_stable_on_reload(self, tmp_path):
        path = tmp_path / "collector.token"
        first = load_or_create_token(path)
        assert load_or_create_token(path) == first

    def test_empty_token_file_is_rejected(self, tmp_path):
        path = tmp_path / "collector.token"
        path.write_text("\n", encoding="utf-8")
        with pytest.raises(ValueError, match="empty"):
            load_or_create_token(path)


# ── Phase 1: normalization and ingest ─────────────────────────────────────────

class TestNormalizationEntryPoints:
    def test_parse_event_dict_sysmon(self):
        parser = LogParser()
        events = parser.parse_event_dict({
            "@timestamp": "2026-01-15T00:02:10Z",
            "EventID": 1,
            "Image": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "cmd /c whoami",
            "Computer": "WIN-1",
        })
        assert len(events) == 1
        assert events[0].event_type == "process_creation"
        assert events[0].hostname == "WIN-1"
        assert "raw_sha256" in events[0].extra

    def test_parse_event_dict_cloudtrail(self):
        parser = LogParser()
        events = parser.parse_event_dict({
            "eventName": "ConsoleLogin",
            "eventSource": "signin.amazonaws.com",
            "sourceIPAddress": "198.51.100.77",
            "responseElements": {"ConsoleLogin": "Failure"},
        })
        assert events
        assert events[0].event_type == "authentication_failure"
        assert events[0].source_ip == "198.51.100.77"

    def test_parse_text_raw_line(self):
        parser = LogParser()
        events, stats = parser.parse_text(
            "Jan 15 00:01:02 web-01 sshd[1234]: Failed password for root "
            "from 203.0.113.45 port 51234 ssh2"
        )
        assert stats.parsed >= 1
        assert any(e.source_ip == "203.0.113.45" for e in events)


class TestIngestHandler:
    def test_ingest_persists_results_only(self):
        storage = InMemoryStorage()
        engine = MagicMock()
        engine.run_detection.return_value = [{
            "alert_type": "SSH_BRUTEFORCE",
            "name": "SSH brute-force",
            "severity": "HIGH",
            "source_ip": "203.0.113.45",
        }]
        payload = {
            "events": [{
                "event_type": "authentication_failure",
                "source_ip": "203.0.113.45",
                "username": "root",
                "timestamp": "2026-01-15T00:00:00Z",
            }],
            "source": "test-forwarder",
        }
        result, status = handle_ingest(payload, engine, storage)
        assert status == 200
        assert result["events_ingested"] == 1
        assert result["alerts_stored"] == 1
        assert result["iocs_stored"] >= 1
        assert storage.stats()["alerts"] == 1
        assert storage.stats()["iocs"] >= 1

    def test_ingest_rejects_empty_batch(self):
        storage = InMemoryStorage()
        result, status = handle_ingest({"events": []}, MagicMock(), storage)
        assert status == 400
        assert "No events" in result["error"]

    def test_ingest_fails_closed_without_storage(self):
        result, status = handle_ingest({"events": [{"event_type": "x"}]}, MagicMock(), None)
        assert status == 503
        assert result["error"] == "Storage not available"

    def test_ingest_accepts_raw_lines(self):
        storage = InMemoryStorage()
        engine = MagicMock()
        engine.run_detection.return_value = []
        result, status = handle_ingest(
            ["Jan 15 00:01:02 web-01 sshd[1]: Failed password for root from 10.0.0.5 port 1 ssh2"],
            engine, storage,
        )
        assert status == 200
        assert result["events_ingested"] == 1
        assert result["events_rejected"] == 0

    def test_alert_derived_iocs_are_persisted(self):
        from cluestream.api.handlers._persist import persist_alert_entities

        storage = InMemoryStorage()
        count = persist_alert_entities([{
            "alert_type": "SSH_BRUTEFORCE",
            "severity": "HIGH",
            "source_ip": "203.0.113.45",
            "username": "root",
        }], storage)
        assert count == 2
        assert storage.stats()["iocs"] == 2

    def test_analyze_persists_when_storage_supplied(self):
        storage = InMemoryStorage()
        engine = MagicMock()
        engine.run_detection.return_value = [{"alert_type": "TEST", "name": "t"}]
        result, status = handle_analyze({"events": [{"event_type": "x"}]}, engine, storage)
        assert status == 200
        assert result["persisted"] is True
        assert storage.stats()["alerts"] == 1


# ── Phase 2: routes, status and lifecycle ─────────────────────────────────────

class TestRoutesAndStatus:
    def test_new_routes_registered(self):
        registered = {(r.method, r.path) for r in ROUTES}
        assert ("POST", "/api/v1/logs") in registered
        assert ("GET", "/api/v1/status") in registered

    def test_status_without_manager(self):
        result, status = handle_status(None, InMemoryStorage())
        assert status == 200
        assert result["streaming"]["running"] is False
        assert "alerts" in result["storage"]

    def test_status_with_manager_hides_sensitive_data(self):
        manager = MagicMock()
        manager.stats.return_value = {
            "running": True, "events_ingested": 5, "sources": [],
            "detector": {"secret": "value"},
        }
        result, status = handle_status(manager, None)
        assert status == 200
        assert result["streaming"]["events_ingested"] == 5
        assert "detector" not in result["streaming"]


class TestStreamingLifecycle:
    def test_raw_text_is_normalized_before_detection(self):
        manager = StreamingManager(mode=OperationMode.LIVE, batch_size=100)
        try:
            manager.ingest_batch([
                "Jan 15 00:01:02 web-01 sshd[1]: Failed password for root "
                "from 203.0.113.45 port 1 ssh2"
            ])
            buffered = list(manager.buffer.drain())
            assert len(buffered) == 1
            assert buffered[0].get("source_ip") == "203.0.113.45"
            assert buffered[0].get("event_type") != "json_event"
        finally:
            manager.stop()

    def test_periodic_flush_empties_buffer(self):
        manager = StreamingManager(
            mode=OperationMode.LIVE,
            batch_size=100,
            flush_interval_sec=0.1,
            buffer_size=100,
        )
        try:
            manager.start()
            manager.ingest_batch([{"event_type": "authentication_failure"}])
            assert manager.buffer.size() == 1
            deadline = time.time() + 2.0
            while time.time() < deadline and manager.buffer.size() > 0:
                time.sleep(0.05)
            assert manager.buffer.size() == 0
            assert manager.stats()["events_ingested"] == 1
        finally:
            manager.stop()


# ── HTTP collector authentication ─────────────────────────────────────────────

def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _post(port: int, payload, token: str | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    conn.request("POST", "/api/v1/logs", json.dumps(payload), headers)
    response = conn.getresponse()
    body = response.read()
    status = response.status
    conn.close()
    return status, json.loads(body.decode("utf-8"))


class TestHTTPCollector:
    def test_auth_required_and_bearer_accepted(self):
        port = _free_port()
        received = []
        collector = HTTPLogCollector(
            host="127.0.0.1", port=port, mode=OperationMode.LIVE,
            token="test-collector-token", callback=received.append,
        )
        collector.start()
        try:
            deadline = time.time() + 3.0
            while time.time() < deadline:
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=0.2)
                    conn.request("POST", "/api/v1/logs", "{}")
                    conn.getresponse().read()
                    conn.close()
                    break
                except OSError:
                    time.sleep(0.02)

            status, body = _post(port, {"event_type": "test"})
            assert status == 401
            assert "token" in body["error"].lower()
            assert received == []

            status, body = _post(port, {"event_type": "test"}, "test-collector-token")
            assert status == 200
            assert body["status"] == "ok"
            assert len(received) == 1
            assert collector.stats()["authenticated"] is True
            assert "token" not in json.dumps(collector.stats())

            # Wrapper batches must be unwrapped into individual events.
            status, body = _post(
                port, {"events": [{"event_type": "test"}, {"event_type": "test"}]},
                "test-collector-token",
            )
            assert status == 200
            assert len(received) == 3
        finally:
            collector.stop()


# ── Phase 4: syslog and file watcher ──────────────────────────────────────────

class TestPhase4Config:
    def test_syslog_protocol_validated(self, tmp_path):
        path = tmp_path / "config.yaml"
        path.write_text(
            "collectors:\n  enabled: true\n  syslog:\n"
            "    enabled: true\n    protocol: sctp\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match="protocol"):
            load_config(str(path))

    def test_file_watcher_requires_directory(self, tmp_path):
        path = tmp_path / "config.yaml"
        path.write_text(
            "collectors:\n  enabled: true\n  file_watcher:\n"
            "    enabled: true\n    directory: ''\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match="directory is required"):
            load_config(str(path))

    def test_source_requires_global_enabled(self, tmp_path):
        path = tmp_path / "config.yaml"
        path.write_text(
            "collectors:\n  enabled: false\n  syslog:\n    enabled: true\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match="collectors.enabled must be true"):
            load_config(str(path))


class TestFileIngestion:
    def test_ingest_normalized_events(self):
        manager = StreamingManager(mode=OperationMode.LIVE, batch_size=100)
        manager.ingest_normalized([
            {"event_type": "authentication_failure", "source_ip": "10.0.0.5"}
        ])
        assert manager.stats()["events_ingested"] == 1
        assert manager.buffer.size() == 1

    def test_ingest_file_parses_log(self, tmp_path):
        log = tmp_path / "auth.log"
        log.write_text(
            "Jan 15 00:01:02 web-01 sshd[1]: Failed password for root "
            "from 203.0.113.45 port 1 ssh2\n",
            encoding="utf-8",
        )
        manager = StreamingManager(mode=OperationMode.LIVE, batch_size=100)
        manager.ingest_file(log, max_mb=1, max_events=100)
        assert manager.stats()["events_ingested"] == 1
        buffered = list(manager.buffer.drain())
        assert buffered[0]["source_ip"] == "203.0.113.45"

    def test_ingest_file_rejects_symlink_and_oversize(self, tmp_path):
        log = tmp_path / "auth.log"
        log.write_text("Jan 15 00:01:02 web-01 sshd[1]: Failed password\n", encoding="utf-8")
        link = tmp_path / "link.log"
        link.symlink_to(log)
        big = tmp_path / "big.log"
        big.write_bytes(b"x" * (1024 * 1024 + 1))

        manager = StreamingManager(mode=OperationMode.LIVE, batch_size=100)
        manager.ingest_file(link, max_mb=1)
        manager.ingest_file(big, max_mb=1)
        assert manager.stats()["errors"] == 2
        assert manager.stats()["events_ingested"] == 0


class TestPhase4SourcesLive:
    def test_file_watcher_source_feeds_manager(self, tmp_path):
        from cluestream.streaming.sources.file_watcher import FileWatcher

        drop = tmp_path / "drop"
        drop.mkdir()
        (drop / "auth.log").write_text(
            "Jan 15 00:01:02 web-01 sshd[1]: Failed password for root "
            "from 203.0.113.45 port 1 ssh2\n",
            encoding="utf-8",
        )
        manager = StreamingManager(
            mode=OperationMode.LIVE, batch_size=100, flush_interval_sec=0.2
        )
        watcher = FileWatcher(
            str(drop),
            lambda path: manager.ingest_file(path, max_mb=1),
            poll_interval=0.5,
            mode=OperationMode.LIVE,
        )
        manager.add_source(watcher)
        try:
            manager.start()
            deadline = time.time() + 4.0
            while time.time() < deadline and manager.stats()["events_ingested"] < 1:
                time.sleep(0.1)
            assert manager.stats()["events_ingested"] >= 1
        finally:
            manager.stop()

    def test_syslog_source_feeds_manager(self):
        from cluestream.streaming.sources.syslog import SyslogListener

        port = _free_port()
        manager = StreamingManager(
            mode=OperationMode.LIVE, batch_size=100, flush_interval_sec=0.2
        )
        listener = SyslogListener(
            host="127.0.0.1", port=port, protocol="udp",
            mode=OperationMode.LIVE,
            callback=lambda text, addr: manager.ingest_batch([text]),
        )
        manager.add_source(listener)
        try:
            manager.start()
            time.sleep(0.3)
            sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sender.sendto(
                b"Jan 15 00:01:02 web-01 sshd[1]: Failed password for root "
                b"from 203.0.113.45 port 1 ssh2",
                ("127.0.0.1", port),
            )
            sender.close()
            deadline = time.time() + 4.0
            while time.time() < deadline and manager.stats()["events_ingested"] < 1:
                time.sleep(0.1)
            assert manager.stats()["events_ingested"] >= 1
            assert listener.stats()["messages_received"] >= 1
        finally:
            manager.stop()

    def test_status_reports_all_sources(self):
        from cluestream.streaming.sources.file_watcher import FileWatcher
        from cluestream.streaming.sources.syslog import SyslogListener

        manager = StreamingManager(mode=OperationMode.LIVE, batch_size=100)
        manager.add_source(FileWatcher(
            "/tmp", lambda path: None, mode=OperationMode.LIVE
        ))
        manager.add_source(SyslogListener(
            host="127.0.0.1", port=_free_port(), mode=OperationMode.LIVE
        ))
        result, status = handle_status(manager, None)
        assert status == 200
        sources = result["streaming"]["sources"]
        assert len(sources) == 2
        assert any("directory" in s for s in sources)
        assert any("protocol" in s for s in sources)
