"""Phase 6 tests: durable queue, token rotation and packaging basics."""
from __future__ import annotations

import subprocess
import sys
import time

import pytest

from cluestream.config import ConfigError, load_config
from cluestream.event_store import EventStore, new_spool_path
from cluestream.mode import OperationMode
from cluestream.streaming.manager import StreamingManager
from cluestream.streaming.durable_buffer import DurableEventBuffer
from cluestream.streaming.sources.http_collector import (
    load_or_create_token,
    rotate_token,
    token_info,
)


class TestDurableBuffer:
    def test_spills_and_drains_in_order(self, tmp_path):
        buffer = DurableEventBuffer(
            max_size=10,
            spill_threshold_events=3,
            max_spool_mb=1,
            spool_dir=str(tmp_path),
        )
        try:
            for i in range(5):
                buffer.put({"i": i})
            stats = buffer.stats()
            assert stats["spilled"] is True
            assert stats["on_disk"] >= 2
            drained = buffer.drain()
            assert [event["i"] for event in drained] == [0, 1, 2, 3, 4]
            assert buffer.size() == 0
            assert buffer.stats()["dropped"] == 0
        finally:
            buffer.close()

    def test_close_removes_private_spool(self, tmp_path):
        buffer = DurableEventBuffer(
            max_size=4, spill_threshold_events=2,
            max_spool_mb=1, spool_dir=str(tmp_path),
        )
        buffer.put({"a": 1})
        buffer.put({"a": 2})
        buffer.put({"a": 3})
        spool_root = buffer._store.root
        assert spool_root.exists()
        buffer.close()
        assert not spool_root.exists()

    def test_periodic_flush_uses_spool_from_flush_thread(self, tmp_path):
        buffer = DurableEventBuffer(
            max_size=100, spill_threshold_events=2,
            max_spool_mb=8, spool_dir=str(tmp_path),
        )
        manager = StreamingManager(
            mode=OperationMode.LIVE, batch_size=100,
            flush_interval_sec=0.1, buffer=buffer,
        )
        try:
            manager.start()
            for i in range(3):
                buffer.put({"event_type": "authentication_failure", "i": i})
            deadline = time.time() + 3.0
            while time.time() < deadline and buffer.size() > 0:
                time.sleep(0.05)
            assert buffer.size() == 0
            assert manager.errors == 0
        finally:
            manager.stop()
            buffer.close()

    def test_manager_accepts_injected_buffer(self, tmp_path):
        buffer = DurableEventBuffer(
            max_size=10, spill_threshold_events=2,
            max_spool_mb=1, spool_dir=str(tmp_path),
        )
        manager = StreamingManager(mode=OperationMode.LIVE, buffer=buffer)
        try:
            assert manager.buffer is buffer
            manager.ingest_batch([{"event_type": "test"}] * 3)
            assert manager.stats()["events_ingested"] == 3
        finally:
            manager.stop()
            buffer.close()


class TestEventStoreSequences:
    def test_get_by_seq_stable_after_delete(self, tmp_path):
        store = EventStore(new_spool_path(str(tmp_path)), max_mb=1)
        try:
            for i in range(3):
                store.append({"i": i})
            assert store.get_by_seq(1)["i"] == 0
            assert store.delete_up_to(2) == 2
            assert store.get_by_seq(3)["i"] == 2
        finally:
            store.close()


class TestDurableConfig:
    def test_defaults_disabled(self):
        cfg = load_config()
        assert cfg["collectors"]["durable_buffer"]["enabled"] is False

    def test_threshold_must_not_exceed_max(self, tmp_path):
        path = tmp_path / "config.yaml"
        path.write_text(
            "collectors:\n  durable_buffer:\n"
            "    enabled: true\n    max_size: 10\n"
            "    spill_threshold_events: 20\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match="spill_threshold_events must be <="):
            load_config(str(path))


class TestTokenRotation:
    def test_rotation_changes_token_and_keeps_permissions(self, tmp_path):
        path = tmp_path / "collector.token"
        first = load_or_create_token(path)
        second_token_path = rotate_token(path)
        assert second_token_path == path
        second = load_or_create_token(path)
        assert second != first
        assert (path.stat().st_mode & 0o777) == 0o600

    def test_token_info_never_includes_secret(self, tmp_path):
        path = tmp_path / "collector.token"
        secret = load_or_create_token(path)
        info = token_info(path)
        assert info["exists"] is True
        assert secret not in str(info)
        assert "token" not in info

    def test_missing_token_info(self, tmp_path):
        info = token_info(tmp_path / "missing.token")
        assert info["exists"] is False


class TestCLISurface:
    def test_collect_token_help(self):
        result = subprocess.run(
            [sys.executable, "-m", "cluestream", "collect-token", "--help"],
            capture_output=True, text=True, check=True,
        )
        assert "rotate" in result.stdout
        assert "status" in result.stdout

    def test_live_help_still_has_no_fake_tls_flags(self):
        result = subprocess.run(
            [sys.executable, "-m", "cluestream", "live", "--help"],
            capture_output=True, text=True, check=True,
        )
        assert "--host" in result.stdout
        assert "--port" in result.stdout
        assert "--tls" not in result.stdout
        assert "--cert" not in result.stdout
