"""Phase 5 tests: encrypted expiring raw-evidence vault and retention policy."""
from __future__ import annotations

import os

import pytest

from cluestream.api.storage import InMemoryStorage
from cluestream.api.routes import ROUTES
from cluestream.api.handlers._persist import (
    RetentionPolicy,
    configure_from_config,
    configure_retention,
    current_retention,
    persist_alerts,
)
from cluestream.api.handlers.raw_evidence import (
    handle_get_raw_evidence,
    handle_list_raw_evidence,
    handle_purge,
    handle_retention,
)
from cluestream.config import ConfigError, load_config
from cluestream.storage.evidence_vault import (
    load_or_create_key,
    seal,
    unseal,
)
from cluestream.storage.retention import RetentionPurger
from cluestream.storage.sqlite_backend import SQLiteBackend


@pytest.fixture(autouse=True)
def restore_retention_policy():
    previous = current_retention()
    yield
    configure_retention(previous)


# ── Vault crypto ──────────────────────────────────────────────────────────────

class TestEvidenceVault:
    def test_key_created_private_and_stable(self, tmp_path):
        path = tmp_path / "keys" / "vault.key"
        key = load_or_create_key(path)
        assert len(key) == 32
        assert (path.stat().st_mode & 0o777) == 0o600
        assert load_or_create_key(path) == key

    def test_seal_unseal_roundtrip(self):
        key = os.urandom(32)
        payload = b'{"events": ["a", "b", "c"]}'
        blob = seal(payload, key)
        assert blob != payload
        assert unseal(blob, key) == payload

    def test_tamper_is_detected(self):
        key = os.urandom(32)
        blob = bytearray(seal(b"important evidence", key))
        blob[len(blob) // 2] ^= 0x01
        with pytest.raises(ValueError, match="authentication failed"):
            unseal(bytes(blob), key)

    def test_wrong_key_is_rejected(self):
        blob = seal(b"secret", os.urandom(32))
        with pytest.raises(ValueError, match="authentication failed"):
            unseal(blob, os.urandom(32))


# ── Storage backend ───────────────────────────────────────────────────────────

class TestRawEvidenceStorage:
    def test_store_get_list_and_purge(self, tmp_path):
        backend = SQLiteBackend(str(tmp_path / "live.db"))
        backend.initialize()
        key = os.urandom(32)
        alert_id = backend.store_alert({
            "alert_type": "SSH_BRUTEFORCE", "name": "brute", "severity": "HIGH",
        })
        evidence_id = backend.store_raw_evidence(
            alert_id,
            {"alert_type": "SSH_BRUTEFORCE", "events": [{"raw": "failed password"}]},
            ttl_hours=1,
            vault_key=key,
        )

        record = backend.get_raw_evidence(evidence_id, key)
        assert record["alert_id"] == alert_id
        assert record["payload"]["events"][0]["raw"] == "failed password"
        assert len(record["sha256"]) == 64

        listed = backend.list_raw_evidence(alert_id=alert_id)
        assert len(listed) == 1
        assert "payload" not in listed[0]
        assert "sha256" in listed[0]

        assert backend.stats()["raw_evidence"] == 1
        assert backend.purge_expired_raw_evidence("2099-01-01T00:00:00+00:00") == 1
        assert backend.stats()["raw_evidence"] == 0
        assert backend.retention_audit()[0]["purged"] == 1
        backend.close()

    def test_get_missing_returns_none(self, tmp_path):
        backend = SQLiteBackend(str(tmp_path / "live.db"))
        backend.initialize()
        assert backend.get_raw_evidence("missing", os.urandom(32)) is None
        backend.close()

    def test_manager_and_wrapper_delegate(self, tmp_path):
        storage = InMemoryStorage(db_path=str(tmp_path / "live.db"))
        alert_id = storage.store_alert({"alert_type": "T", "name": "t"})
        key = os.urandom(32)
        eid = storage.store_raw_evidence(alert_id, {"x": 1}, 1, key)
        assert storage.get_raw_evidence(eid, key)["payload"] == {"x": 1}
        assert storage.stats()["raw_evidence"] == 1
        storage.close()


# ── Config validation ─────────────────────────────────────────────────────────

class TestRetentionConfig:
    def test_defaults_are_results_only(self):
        cfg = load_config()
        ret = cfg["storage"]["retention"]
        assert ret["normal_events_hours"] == 0
        assert ret["alert_evidence_hours"] == 0

    def test_vault_requires_key_file(self, tmp_path):
        path = tmp_path / "config.yaml"
        path.write_text(
            "storage:\n  retention:\n    alert_evidence_hours: 72\n"
            "    vault_key_file: ''\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match="vault_key_file is required"):
            load_config(str(path))

    def test_normal_event_retention_is_rejected(self, tmp_path):
        path = tmp_path / "config.yaml"
        path.write_text(
            "storage:\n  retention:\n    normal_events_hours: 24\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match="normal_events_hours must be 0"):
            load_config(str(path))

    def test_configure_from_config_creates_key(self, tmp_path):
        key_file = tmp_path / "vault.key"
        policy = configure_from_config({
            "storage": {"retention": {
                "alert_evidence_hours": 48,
                "vault_key_file": str(key_file),
                "max_events_per_alert": 5,
            }}
        })
        assert policy.enabled is True
        assert policy.alert_evidence_hours == 48
        assert key_file.exists()
        assert (key_file.stat().st_mode & 0o777) == 0o600


# ── Persistence policy ────────────────────────────────────────────────────────

class TestPersistWithVault:
    def test_alerts_get_sealed_evidence(self, tmp_path):
        key = load_or_create_key(tmp_path / "vault.key")
        configure_retention(RetentionPolicy(24, 10, key))
        storage = InMemoryStorage(db_path=str(tmp_path / "live.db"))
        alerts = [{
            "alert_type": "SSH_BRUTEFORCE",
            "name": "brute",
            "severity": "HIGH",
            "evidence_events": [{"raw": "failed password"}, {"raw": "accepted"}],
        }]
        ids = persist_alerts(alerts, storage)
        assert len(ids) == 1
        assert storage.stats()["alerts"] == 1
        assert storage.stats()["raw_evidence"] == 1
        record = storage.get_raw_evidence(
            storage.list_raw_evidence()[0]["id"], key
        )
        assert record["payload"]["events"][0]["raw"] == "failed password"
        storage.close()

    def test_strict_policy_stores_no_raw_evidence(self, tmp_path):
        configure_retention(RetentionPolicy(0, 25, None))
        storage = InMemoryStorage(db_path=str(tmp_path / "live.db"))
        persist_alerts([{"alert_type": "T", "name": "t",
                         "evidence_events": [{"raw": "x"}]}], storage)
        assert storage.stats()["raw_evidence"] == 0
        storage.close()


# ── API handlers and routes ───────────────────────────────────────────────────

class TestRetentionHandlers:
    def test_routes_registered(self):
        registered = {(r.method, r.path) for r in ROUTES}
        assert ("GET", "/api/v1/retention") in registered
        assert ("GET", "/api/v1/raw-evidence") in registered
        assert ("GET", "/api/v1/raw-evidence/{evidence_id}") in registered
        assert ("POST", "/api/v1/maintenance/purge") in registered

    def test_handlers(self, tmp_path):
        key = load_or_create_key(tmp_path / "vault.key")
        configure_retention(RetentionPolicy(1, 25, key))
        storage = InMemoryStorage(db_path=str(tmp_path / "live.db"))
        aid = storage.store_alert({"alert_type": "T", "name": "t"})
        eid = storage.store_raw_evidence(aid, {"raw": "evidence"}, 1, key)

        result, status = handle_retention(storage)
        assert status == 200
        assert result["vault_enabled"] is True
        assert "vault_key" not in result

        result, status = handle_list_raw_evidence({}, storage)
        assert status == 200
        assert result["count"] == 1
        assert "payload" not in result["evidence"][0]

        result, status = handle_get_raw_evidence(eid, storage)
        assert status == 200
        assert result["payload"] == {"raw": "evidence"}

        result, status = handle_purge(storage)
        assert status == 200
        assert result["purged"] == 0
        storage.close()

    def test_get_without_vault_returns_503(self, tmp_path):
        configure_retention(RetentionPolicy(0, 25, None))
        storage = InMemoryStorage(db_path=str(tmp_path / "live.db"))
        result, status = handle_get_raw_evidence("anything", storage)
        assert status == 503
        storage.close()


class TestRetentionPurger:
    def test_purge_once_counts(self):
        class FakeStorage:
            def purge_expired_raw_evidence(self, now_iso=None):
                return 3

        purger = RetentionPurger(FakeStorage(), interval_sec=60)
        assert purger.purge_once() == 3
        assert purger.stats()["last_purged"] == 3
