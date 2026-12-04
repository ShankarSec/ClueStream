"""Edge case tests (Phase 8).

Tests error handling, malformed input, boundary conditions, and graceful
degradation across all components.
"""

from cluestream.auth.validation import (
    validate_username,
    validate_password,
    validate_filename,
    validate_ip_address,
    sanitize_redirect_url,
)
from cluestream.storage.sqlite_backend import SQLiteBackend
from cluestream.streaming.buffer import EventBuffer
from cluestream.streaming.detector import StreamingDetector
from cluestream.mode import OperationMode, detect_mode


class TestValidationEdgeCases:
    """Tests for input validation edge cases."""

    def test_username_boundary_lengths(self):
        """Username should accept exactly 3 and 64 chars, reject 2 and 65."""
        assert validate_username("abc") is None  # Exactly 3
        assert validate_username("a" * 64) is None  # Exactly 64
        assert validate_username("ab") is not None  # Only 2
        assert validate_username("a" * 65) is not None  # 65 chars

    def test_password_boundary_lengths(self):
        """Password should accept exactly 10 and 128 chars."""
        assert validate_password("a" * 10) is None  # Exactly 10
        assert validate_password("a" * 128) is None  # Exactly 128
        assert validate_password("a" * 9) is not None  # Only 9
        assert validate_password("a" * 129) is not None  # 129

    def test_filename_path_traversal_variants(self):
        """validate_filename should reject all path traversal variants."""
        assert validate_filename("../../../etc/passwd") is not None
        assert validate_filename("..\\..\\windows\\win.ini") is not None
        assert validate_filename("/etc/passwd") is not None  # Absolute path
        assert validate_filename("normal.log") is None
        assert validate_filename("file.with.dots.log") is None
        assert validate_filename("CON") is not None  # Reserved name
        assert validate_filename("NUL.txt") is not None  # Reserved name

    def test_filename_null_byte(self):
        """validate_filename should reject null bytes."""
        assert validate_filename("test\x00.log") is not None

    def test_filename_control_chars(self):
        """validate_filename should reject control characters."""
        assert validate_filename("test\n.log") is not None
        assert validate_filename("test\r.log") is not None

    def test_ip_address_validation(self):
        """validate_ip_address should accept IPv4 and IPv6."""
        assert validate_ip_address("10.0.0.5") is None
        assert validate_ip_address("192.168.1.1") is None
        assert validate_ip_address("2001:db8::1") is None  # Compressed IPv6
        assert validate_ip_address("::1") is None  # Loopback IPv6
        assert validate_ip_address("999.999.999.999") is not None
        assert validate_ip_address("not-an-ip") is not None
        assert validate_ip_address("") is not None

    def test_redirect_url_edge_cases(self):
        """sanitize_redirect_url should handle edge cases."""
        assert sanitize_redirect_url("/") == "/"
        assert sanitize_redirect_url("/path/to/resource") == "/path/to/resource"
        assert sanitize_redirect_url("https://evil.com") is None
        assert sanitize_redirect_url("ftp://evil.com") is None
        assert sanitize_redirect_url("\\\\evil.com\\share") is None
        assert sanitize_redirect_url("/safe?query=1") == "/safe?query=1"


class TestEventBufferEdgeCases:
    """Tests for EventBuffer edge cases."""

    def test_buffer_max_size_1(self):
        """Buffer with max_size=1 should only keep the latest event."""
        buf = EventBuffer(max_size=1)
        buf.put({"id": 1})
        buf.put({"id": 2})
        assert buf.size() == 1
        event = buf.get(block=False)
        assert event["id"] == 2

    def test_buffer_drain_partial(self):
        """drain() with max_events should return partial results."""
        buf = EventBuffer(max_size=100)
        for i in range(5):
            buf.put({"i": i})
        events = buf.drain(max_events=2)
        assert len(events) == 2
        assert buf.size() == 3

    def test_buffer_concurrent_access(self):
        """Buffer should handle concurrent put/get without errors."""
        import threading
        buf = EventBuffer(max_size=1000)
        errors = []

        def producer(n):
            for i in range(n):
                try:
                    buf.put({"i": i})
                except Exception as e:
                    errors.append(str(e))

        def consumer(n):
            for _ in range(n):
                try:
                    buf.get(block=False)
                except Exception as e:
                    errors.append(str(e))

        threads = []
        for _ in range(4):
            threads.append(threading.Thread(target=producer, args=(100,)))
            threads.append(threading.Thread(target=consumer, args=(100,)))
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(errors) == 0

    def test_buffer_stats(self):
        """buffer.stats() should return correct stats."""
        buf = EventBuffer(max_size=50)
        for i in range(10):
            buf.put({"i": i})
        stats = buf.stats()
        assert stats["size"] == 10
        assert stats["max_size"] == 50
        assert stats["dropped"] == 0


class TestStreamingDetectorEdgeCases:
    """Tests for StreamingDetector edge cases."""

    def test_detector_offline_returns_empty(self):
        """StreamingDetector in offline mode should return no alerts."""
        det = StreamingDetector(mode=OperationMode.OFFLINE, batch_size=1)
        alerts = det.ingest_event({"event_type": "auth_failure"})
        assert alerts == []

    def test_detector_live_accepts_events(self):
        """StreamingDetector in live mode should accept events."""
        det = StreamingDetector(mode=OperationMode.LIVE, batch_size=5)
        # Feed fewer than batch_size events - should return empty
        for i in range(3):
            alerts = det.ingest_event({
                "event_type": "auth_failure",
                "source_ip": "10.0.0.5",
                "timestamp": "2026-01-01T00:00:00Z",
            })
            assert alerts == []
        # Flush should process remaining
        alerts = det.flush()
        assert isinstance(alerts, list)

    def test_detector_stats(self):
        """detector.stats() should return correct values."""
        det = StreamingDetector(mode=OperationMode.LIVE, batch_size=10)
        stats = det.stats()
        assert stats["mode"] == "live"
        assert stats["is_live"] is True
        assert stats["buffer_size"] == 0
        assert stats["events_processed"] == 0


class TestSQLiteEdgeCases:
    """Tests for SQLite backend edge cases."""

    def test_empty_database_stats(self, tmp_path):
        """stats() on empty database should return zeros."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()
        stats = backend.stats()
        assert stats["alerts"] == 0
        assert stats["iocs"] == 0
        assert stats["cases"] == 0
        assert stats["evidence"] == 0
        backend.close()

    def test_get_case_missing_returns_none(self, tmp_path):
        """get_case for missing ID should return None."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()
        assert backend.get_case("nonexistent-id") is None
        backend.close()

    def test_update_case_no_changes(self, tmp_path):
        """update_case with no valid fields should return False."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()
        cid = backend.create_case({"title": "Test"})
        ok = backend.update_case(cid, {})
        assert ok is False
        backend.close()

    def test_large_alert_payload(self, tmp_path):
        """SQLite should handle alerts with large raw_data."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()
        large_data = {"data": "x" * 10000}
        aid = backend.store_alert({
            "alert_type": "LARGE",
            "name": "Large payload",
            "severity": "LOW",
            "raw_data": large_data,
        })
        assert aid is not None
        alerts = backend.get_alerts()
        assert len(alerts) == 1
        assert "raw_data" in alerts[0]
        backend.close()


class TestModeSwitchEdgeCases:
    """Tests for mode switching edge cases."""

    def test_env_var_case_insensitive(self):
        """CLUESTREAM_MODE should be case-insensitive."""
        import os
        os.environ["CLUESTREAM_MODE"] = "LiVe"
        assert detect_mode(None) == OperationMode.LIVE
        del os.environ["CLUESTREAM_MODE"]

    def test_env_var_with_spaces(self):
        """CLUESTREAM_MODE with whitespace should still work after strip."""
        import os
        os.environ["CLUESTREAM_MODE"] = "  offline  "
        assert detect_mode(None) == OperationMode.OFFLINE
        del os.environ["CLUESTREAM_MODE"]
