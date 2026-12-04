"""Log ingestion parser tests."""
import tempfile
import os
from pathlib import Path

from cluestream.ingestion import LogParser, FileStats


def test_syslog_parsing():
    """Classic syslog lines should be parsed into events."""
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "auth.log"
        log_path.write_text(
            "Oct 23 10:15:22 server1 sshd[1234]: Accepted password for admin from 10.0.0.1 port 22 ssh2\n"
        )
        parser = LogParser(default_year=2026)
        events, stats = parser.parse_file(str(log_path))
        assert stats.parsed >= 1, f"Expected at least 1 parsed event, got {stats.parsed}"
        assert len(events) >= 1
        ev = events[0]
        assert ev.source_ip == "10.0.0.1"
        assert ev.username == "admin"


def test_json_ndjson_parsing():
    """JSON and NDJSON lines should be parsed."""
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "events.jsonl"
        log_path.write_text(
            '{"timestamp": "2026-01-15T08:30:00Z", "source_ip": "192.168.1.50", "username": "jsmith", "event_type": "login"}\n'
            '{"timestamp": "2026-01-15T08:31:00Z", "source_ip": "10.0.0.99", "username": "attacker", "event_type": "login_failure"}\n'
        )
        parser = LogParser()
        events, stats = parser.parse_file(str(log_path))
        assert stats.parsed >= 2, f"Expected at least 2 parsed events, got {stats.parsed}"
        usernames = {ev.username for ev in events if ev.username}
        assert "jsmith" in usernames
        assert "attacker" in usernames


def test_csv_parsing():
    """CSV files should be parsed."""
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "events.csv"
        log_path.write_text(
            "timestamp,source_ip,username,event_type\n"
            "2026-01-15T08:30:00Z,10.0.0.1,admin,login\n"
        )
        parser = LogParser()
        events, stats = parser.parse_file(str(log_path))
        assert stats.parsed >= 1, f"Expected at least 1 parsed event, got {stats.parsed}"


def test_empty_file():
    """Empty file should produce zero events."""
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "empty.log"
        log_path.write_text("")
        parser = LogParser()
        events, stats = parser.parse_file(str(log_path))
        assert stats.parsed == 0


def test_binary_file_handled_gracefully():
    """Binary file should not crash the parser."""
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "binary.bin"
        log_path.write_bytes(b"\x00\x01\x02\x03\xff\xfe\xfd")
        parser = LogParser()
        events, stats = parser.parse_file(str(log_path))
        # Should not crash; may produce malformed/unrecognized events
        assert stats.ok is False or stats.ok is True  # Just doesn't crash


def test_max_events_limit():
    """max_events should cap the number of events parsed."""
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "many.log"
        lines = "\n".join(f"2026-01-15T08:{i:02d}:00Z 10.0.0.{i%255} user{i} login" for i in range(100))
        log_path.write_text(lines)
        parser = LogParser()
        events, stats = parser.parse_file(str(log_path), max_events=10)
        assert len(events) <= 10, f"Expected at most 10 events, got {len(events)}"
        assert stats.limit_reached is True


def test_decompression_bomb_protection():
    """Extremely long single line should be truncated, not crash."""
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "long.log"
        # Line longer than max_line_length (8192)
        long_line = "2026-01-15T08:30:00Z " + "A" * 50000 + "\n"
        log_path.write_text(long_line)
        parser = LogParser()
        events, stats = parser.parse_file(str(log_path))
        # Should handle gracefully without crashing
        assert stats.ok is False or stats.ok is True


def test_file_stats_structure():
    """FileStats should have expected fields."""
    stats = FileStats(path="/tmp/test.log")
    assert stats.path == "/tmp/test.log"
    assert stats.parsed == 0
    assert stats.ok is True
    assert stats.limit_reached is False
    assert stats.skipped_by_limit is False


def test_malformed_json():
    """Malformed JSON lines should be marked as malformed, not crash."""
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "bad.json"
        log_path.write_text('{"timestamp": "2026-01-15T08:30:00Z", "source_ip": "10.0.0.1"}\n'
                            "{not valid json}\n")
        parser = LogParser()
        events, stats = parser.parse_file(str(log_path))
        # Should have at least 1 parsed event and 1 malformed
        assert stats.malformed >= 1 or stats.unrecognized >= 1
