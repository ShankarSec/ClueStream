"""SQLite storage backend tests (Phase 8).

Tests the persistent SQLite storage backend: CRUD operations for alerts,
IOCs, cases, and evidence; persistence across connections; stats;
thread safety.
"""
import os

import pytest

from cluestream.storage.sqlite_backend import SQLiteBackend
from cluestream.storage.manager import StorageManager
from cluestream.api.storage import InMemoryStorage


class TestSQLiteBackendLifecycle:
    """Tests for SQLite backend initialization and closure."""

    def test_initialize_creates_database(self, tmp_path):
        """initialize() should create the database file."""
        db_path = str(tmp_path / "test.db")
        assert not os.path.exists(db_path)
        backend = SQLiteBackend(db_path)
        backend.initialize()
        assert os.path.exists(db_path)
        backend.close()

    def test_initialize_idempotent(self, tmp_path):
        """initialize() should be safe to call multiple times."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()
        backend.initialize()  # Should not raise
        backend.close()

    def test_close_releases_connection(self, tmp_path):
        """close() should release the database connection."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()
        assert backend._conn is not None
        backend.close()
        assert backend._conn is None


class TestSQLiteBackendAlerts:
    """Tests for alert CRUD operations."""

    def test_store_and_get_alert(self, tmp_path):
        """Store and retrieve an alert."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()

        aid = backend.store_alert({
            "alert_type": "SSH_BRUTEFORCE",
            "name": "SSH attack",
            "severity": "HIGH",
            "confidence": 85,
            "source_ip": "10.0.0.5",
        })
        assert aid is not None

        alerts = backend.get_alerts(limit=10, offset=0)
        assert len(alerts) == 1
        assert alerts[0]["id"] == aid
        assert alerts[0]["alert_type"] == "SSH_BRUTEFORCE"
        assert alerts[0]["source_ip"] == "10.0.0.5"
        backend.close()

    def test_alerts_newest_first(self, tmp_path):
        """Alerts should be returned newest first."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()

        import time
        backend.store_alert({"alert_type": "A", "name": "First", "severity": "LOW"})
        time.sleep(0.01)
        backend.store_alert({"alert_type": "B", "name": "Second", "severity": "HIGH"})

        alerts = backend.get_alerts(limit=10, offset=0)
        assert len(alerts) == 2
        assert alerts[0]["name"] == "Second"
        assert alerts[1]["name"] == "First"
        backend.close()

    def test_alerts_severity_filter(self, tmp_path):
        """Alerts should be filterable by severity."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()

        backend.store_alert({"alert_type": "A", "name": "High", "severity": "HIGH"})
        backend.store_alert({"alert_type": "B", "name": "Low", "severity": "LOW"})
        backend.store_alert({"alert_type": "C", "name": "Med", "severity": "MEDIUM"})

        high = backend.get_alerts(limit=10, offset=0, severity="HIGH")
        assert len(high) == 1
        assert high[0]["name"] == "High"

        low = backend.get_alerts(limit=10, offset=0, severity="LOW")
        assert len(low) == 1
        assert low[0]["name"] == "Low"
        backend.close()

    def test_alerts_pagination(self, tmp_path):
        """Alerts should support limit/offset pagination."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()

        for i in range(5):
            backend.store_alert({"alert_type": "T", "name": f"Alert {i}", "severity": "MEDIUM"})

        page1 = backend.get_alerts(limit=2, offset=0)
        assert len(page1) == 2

        page2 = backend.get_alerts(limit=2, offset=2)
        assert len(page2) == 2

        page3 = backend.get_alerts(limit=2, offset=4)
        assert len(page3) == 1
        backend.close()


class TestSQLiteBackendIOCs:
    """Tests for IOC CRUD operations."""

    def test_store_and_get_ioc(self, tmp_path):
        """Store and retrieve an IOC."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()

        iid = backend.store_ioc({
            "type": "ip",
            "value": "10.0.0.5",
            "severity": "HIGH",
            "confidence": 90,
        })
        assert iid is not None

        iocs = backend.get_iocs()
        assert len(iocs) == 1
        assert iocs[0]["value"] == "10.0.0.5"
        assert iocs[0]["type"] == "ip"
        backend.close()

    def test_iocs_type_filter(self, tmp_path):
        """IOCs should be filterable by type."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()

        backend.store_ioc({"type": "ip", "value": "10.0.0.5", "severity": "HIGH"})
        backend.store_ioc({"type": "domain", "value": "evil.com", "severity": "MEDIUM"})

        ips = backend.get_iocs(type="ip")
        assert len(ips) == 1
        assert ips[0]["type"] == "ip"

        domains = backend.get_iocs(type="domain")
        assert len(domains) == 1
        assert domains[0]["type"] == "domain"
        backend.close()


class TestSQLiteBackendCases:
    """Tests for case CRUD operations."""

    def test_create_and_get_case(self, tmp_path):
        """Create and retrieve a case."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()

        cid = backend.create_case({
            "title": "Investigation",
            "description": "SSH bruteforce",
            "severity": "HIGH",
        })
        assert cid is not None

        case = backend.get_case(cid)
        assert case is not None
        assert case["title"] == "Investigation"
        assert case["status"] == "open"
        assert case["severity"] == "HIGH"
        backend.close()

    def test_get_case_not_found(self, tmp_path):
        """get_case for missing ID should return None."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()
        assert backend.get_case("nonexistent") is None
        backend.close()

    def test_update_case(self, tmp_path):
        """update_case should modify case fields."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()

        cid = backend.create_case({"title": "Original", "status": "open"})
        ok = backend.update_case(cid, {"status": "investigating", "severity": "CRITICAL"})
        assert ok is True

        case = backend.get_case(cid)
        assert case["status"] == "investigating"
        assert case["severity"] == "CRITICAL"
        assert case["title"] == "Original"
        backend.close()

    def test_update_case_not_found(self, tmp_path):
        """update_case for missing ID should return False."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()
        ok = backend.update_case("nonexistent", {"title": "New"})
        assert ok is False
        backend.close()

    def test_list_cases(self, tmp_path):
        """list_cases should return all cases."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()

        backend.create_case({"title": "Case 1", "status": "open"})
        backend.create_case({"title": "Case 2", "status": "closed"})

        cases = backend.list_cases()
        assert len(cases) == 2
        backend.close()

    def test_list_cases_status_filter(self, tmp_path):
        """list_cases should filter by status."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()

        backend.create_case({"title": "Open", "status": "open"})
        backend.create_case({"title": "Closed", "status": "closed"})

        open_cases = backend.list_cases(status="open")
        assert len(open_cases) == 1
        assert open_cases[0]["title"] == "Open"
        backend.close()


class TestSQLiteBackendEvidence:
    """Tests for evidence CRUD operations."""

    def test_store_and_list_evidence(self, tmp_path):
        """Store and retrieve evidence linked to a case."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()

        cid = backend.create_case({"title": "Case", "severity": "MEDIUM"})
        eid = backend.store_evidence(cid, {
            "filename": "auth.log",
            "sha256": "abc123def456",
            "description": "SSH logs",
        })
        assert eid is not None

        evidence = backend.list_evidence(case_id=cid)
        assert len(evidence) == 1
        assert evidence[0]["filename"] == "auth.log"
        assert evidence[0]["sha256"] == "abc123def456"
        assert evidence[0]["case_id"] == cid
        backend.close()

    def test_list_evidence_all(self, tmp_path):
        """list_evidence without case_id should return all evidence."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()

        cid1 = backend.create_case({"title": "Case 1"})
        cid2 = backend.create_case({"title": "Case 2"})
        backend.store_evidence(cid1, {"filename": "a.log", "sha256": "aaa"})
        backend.store_evidence(cid2, {"filename": "b.log", "sha256": "bbb"})

        all_ev = backend.list_evidence()
        assert len(all_ev) == 2
        backend.close()


class TestSQLiteBackendStats:
    """Tests for storage statistics."""

    def test_stats_counts(self, tmp_path):
        """stats() should return counts for all tables."""
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        backend.initialize()

        backend.store_alert({"alert_type": "T", "name": "A", "severity": "LOW"})
        backend.store_ioc({"type": "ip", "value": "1.2.3.4", "severity": "MEDIUM"})
        cid = backend.create_case({"title": "C", "severity": "HIGH"})
        backend.store_evidence(cid, {"filename": "f.log", "sha256": "xxx"})

        stats = backend.stats()
        assert stats["alerts"] == 1
        assert stats["iocs"] == 1
        assert stats["cases"] == 1
        assert stats["evidence"] == 1
        backend.close()


class TestStorageManager:
    """Tests for StorageManager."""

    def test_initialize_and_get_backend(self, tmp_path):
        """StorageManager should initialize and provide backend."""
        db_path = str(tmp_path / "test.db")
        mgr = StorageManager(backend_type="sqlite", db_path=db_path)
        mgr.initialize()
        backend = mgr.get_backend()
        assert backend is not None
        stats = mgr.stats()
        assert isinstance(stats, dict)
        mgr.close()

    def test_invalid_backend_raises(self):
        """Invalid backend type should raise ValueError."""
        mgr = StorageManager(backend_type="oracle")
        with pytest.raises(ValueError, match="Unknown storage backend"):
            mgr.initialize()


class TestInMemoryStorageWrapper:
    """Tests for InMemoryStorage API wrapper (Phase 3 backward compat)."""

    def test_crud_operations(self, tmp_path):
        """InMemoryStorage should support all CRUD operations."""
        db_path = str(tmp_path / "test.db")
        store = InMemoryStorage(db_path=db_path)

        # Case
        cid = store.create_case({"title": "Case", "severity": "HIGH"})
        case = store.get_case(cid)
        assert case["title"] == "Case"

        # Alert
        store.store_alert({"alert_type": "T", "name": "Alert", "severity": "MEDIUM"})
        alerts = store.get_alerts()
        assert len(alerts) == 1

        # IOC
        store.store_ioc({"type": "ip", "value": "1.2.3.4", "severity": "LOW"})
        iocs = store.get_iocs()
        assert len(iocs) == 1

        # Evidence
        store.store_evidence(cid, {"filename": "f.log", "sha256": "hash"})
        ev = store.list_evidence(case_id=cid)
        assert len(ev) == 1

        # Stats
        stats = store.stats()
        assert stats["alerts"] == 1
        assert stats["cases"] == 1
        assert stats["iocs"] == 1
        assert stats["evidence"] == 1

        store.close()

    def test_persistence_across_instances(self, tmp_path):
        """Data should persist across InMemoryStorage instances."""
        db_path = str(tmp_path / "test.db")
        store1 = InMemoryStorage(db_path=db_path)
        cid = store1.create_case({"title": "Persistent", "severity": "HIGH"})
        store1.close()

        store2 = InMemoryStorage(db_path=db_path)
        case = store2.get_case(cid)
        assert case is not None
        assert case["title"] == "Persistent"
        store2.close()
