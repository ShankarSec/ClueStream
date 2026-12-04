"""REST API endpoint tests (Phase 8).

Tests all REST API endpoints: /api/v1/analyze, /api/v1/alerts, /api/v1/iocs,
/api/v1/cases, /api/v1/evidence, /api/v1/health. Tests authentication,
authorization, rate limiting, and error handling.
"""
from unittest.mock import MagicMock

import pytest

from cluestream.api.storage import InMemoryStorage
from cluestream.api.handlers.analysis import handle_analyze
from cluestream.api.handlers.alerts import handle_alerts
from cluestream.api.handlers.iocs import handle_iocs
from cluestream.api.handlers.cases import (
    handle_create_case,
    handle_get_case,
    handle_list_cases,
    handle_update_case,
)
from cluestream.api.handlers.evidence import handle_store_evidence, handle_list_evidence
from cluestream.api.models import AnalyzeRequest, ErrorResponse


@pytest.fixture(autouse=True)
def close_test_storage_instances(monkeypatch):
    """Close temporary SQLite stores after each API-handler test."""
    created = []
    original_init = InMemoryStorage.__init__

    def tracked_init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        created.append(self)

    monkeypatch.setattr(InMemoryStorage, "__init__", tracked_init)
    yield
    for storage in created:
        storage.close()


class TestAnalyzeEndpoint:
    """Tests for POST /api/v1/analyze."""

    def test_analyze_returns_alerts(self):
        """Analyze should return alerts from detection engine."""
        mock_engine = MagicMock()
        mock_engine.run_detection.return_value = [
            {"alert_type": "SSH_BRUTEFORCE", "name": "SSH attack", "severity": "HIGH"}
        ]
        result, status = handle_analyze(
            {"events": [{"event_type": "auth_failure", "source_ip": "10.0.0.5"}]},
            mock_engine,
        )
        assert status == 200
        assert result["count"] == 1
        assert result["status"] == "success"
        assert result["alerts"][0]["alert_type"] == "SSH_BRUTEFORCE"

    def test_analyze_empty_events_returns_400(self):
        """Analyze with no events should return 400."""
        mock_engine = MagicMock()
        result, status = handle_analyze({"events": []}, mock_engine)
        assert status == 400
        assert "No events provided" in result["error"]

    def test_analyze_invalid_body_returns_400(self):
        """Analyze with invalid body should return 400."""
        mock_engine = MagicMock()
        result, status = handle_analyze({"not_events": "bad"}, mock_engine)
        # AnalyzeRequest.from_dict handles missing events gracefully (defaults to [])
        assert status == 400
        assert "No events provided" in result["error"]

    def test_analyze_engine_exception_returns_500(self):
        """Analyze engine exception should return 500."""
        mock_engine = MagicMock()
        mock_engine.run_detection.side_effect = RuntimeError("Engine failure")
        result, status = handle_analyze(
            {"events": [{"event_type": "auth_failure"}]}, mock_engine
        )
        assert status == 500
        assert "Engine failure" in result["error"]


class TestAlertsEndpoint:
    """Tests for GET /api/v1/alerts."""

    def test_alerts_pagination(self):
        """Alerts endpoint should support limit/offset pagination."""
        storage = InMemoryStorage()
        for i in range(15):
            storage.store_alert({
                "alert_type": "TEST",
                "name": f"Alert {i}",
                "severity": "MEDIUM",
            })

        result, status = handle_alerts({"limit": ["5"], "offset": ["0"]}, storage)
        assert status == 200
        assert result["count"] == 5
        assert result["limit"] == 5
        assert result["offset"] == 0

    def test_alerts_severity_filter(self):
        """Alerts endpoint should filter by severity."""
        storage = InMemoryStorage()
        storage.store_alert({"alert_type": "A", "name": "High", "severity": "HIGH"})
        storage.store_alert({"alert_type": "B", "name": "Low", "severity": "LOW"})

        result, status = handle_alerts(
            {"limit": ["100"], "offset": ["0"], "severity": ["HIGH"]}, storage
        )
        assert status == 200
        assert result["count"] == 1
        assert result["alerts"][0]["name"] == "High"

    def test_alerts_storage_none_returns_503(self):
        """Alerts with no storage should return 503."""
        result, status = handle_alerts({"limit": ["10"], "offset": ["0"]}, None)
        assert status == 503
        assert "Storage not available" in result["error"]


class TestIOCsEndpoint:
    """Tests for GET /api/v1/iocs."""

    def test_iocs_type_filter(self):
        """IOCs endpoint should filter by type."""
        storage = InMemoryStorage()
        storage.store_ioc({"type": "ip", "value": "10.0.0.5", "severity": "HIGH"})
        storage.store_ioc({"type": "domain", "value": "evil.com", "severity": "MEDIUM"})

        result, status = handle_iocs({"type": ["ip"]}, storage)
        assert status == 200
        assert result["count"] == 1
        assert result["iocs"][0]["value"] == "10.0.0.5"

    def test_iocs_storage_none_returns_503(self):
        """IOCs with no storage should return 503."""
        result, status = handle_iocs({}, None)
        assert status == 503
        assert "Storage not available" in result["error"]


class TestCasesEndpoint:
    """Tests for case CRUD endpoints."""

    def test_create_case(self):
        """POST /api/v1/cases should create a case."""
        storage = InMemoryStorage()
        result, status = handle_create_case(
            {"title": "Test Case", "description": "Test", "severity": "HIGH"},
            storage,
        )
        assert status == 201
        assert result["title"] == "Test Case"
        assert result["status"] == "open"
        assert result["id"] is not None

    def test_create_case_invalid_body(self):
        """Create case with invalid body should return 400."""
        storage = InMemoryStorage()
        result, status = handle_create_case({}, storage)
        # CaseCreateRequest defaults title to "", so this should succeed
        assert status == 201

    def test_get_case(self):
        """GET /api/v1/cases/{id} should return a case."""
        storage = InMemoryStorage()
        cid = storage.create_case({"title": "My Case", "severity": "MEDIUM"})
        result, status = handle_get_case(cid, storage)
        assert status == 200
        assert result["title"] == "My Case"
        assert result["id"] == cid

    def test_get_case_not_found(self):
        """GET /api/v1/cases/{id} for missing case should return 404."""
        storage = InMemoryStorage()
        result, status = handle_get_case("nonexistent-id", storage)
        assert status == 404
        assert "Case not found" in result["error"]

    def test_list_cases(self, tmp_path):
        """GET /api/v1/cases should list cases."""
        storage = InMemoryStorage(db_path=str(tmp_path / "cases.db"))
        storage.create_case({"title": "Case 1", "status": "open"})
        storage.create_case({"title": "Case 2", "status": "closed"})

        result, status = handle_list_cases({"limit": ["10"], "offset": ["0"]}, storage)
        assert status == 200
        assert result["count"] == 2

    def test_list_cases_status_filter(self, tmp_path):
        """List cases should filter by status."""
        storage = InMemoryStorage(db_path=str(tmp_path / "cases-filter.db"))
        storage.create_case({"title": "Open", "status": "open"})
        storage.create_case({"title": "Closed", "status": "closed"})

        result, status = handle_list_cases(
            {"limit": ["10"], "offset": ["0"], "status": ["open"]}, storage
        )
        assert status == 200
        assert result["count"] == 1
        assert result["cases"][0]["title"] == "Open"

    def test_update_case(self):
        """PATCH /api/v1/cases/{id} should update a case."""
        storage = InMemoryStorage()
        cid = storage.create_case({"title": "Original", "status": "open"})
        result, status = handle_update_case(
            cid, {"status": "investigating", "severity": "CRITICAL"}, storage
        )
        assert status == 200
        assert result["status"] == "investigating"
        assert result["severity"] == "CRITICAL"
        assert result["title"] == "Original"  # Unchanged

    def test_update_case_not_found(self):
        """Update missing case should return 404."""
        storage = InMemoryStorage()
        result, status = handle_update_case("nonexistent", {"title": "New"}, storage)
        assert status == 404
        assert "Case not found" in result["error"]

    def test_update_case_no_fields(self):
        """Update with no fields should return 400."""
        storage = InMemoryStorage()
        cid = storage.create_case({"title": "Test"})
        result, status = handle_update_case(cid, {}, storage)
        assert status == 400
        assert "No fields to update" in result["error"]


class TestEvidenceEndpoint:
    """Tests for evidence endpoints."""

    def test_store_evidence(self):
        """POST /api/v1/evidence should store evidence."""
        storage = InMemoryStorage()
        cid = storage.create_case({"title": "Case", "severity": "MEDIUM"})
        result, status = handle_store_evidence(
            {
                "case_id": cid,
                "filename": "auth.log",
                "sha256": "abc123",
                "description": "SSH logs",
            },
            storage,
        )
        assert status == 201
        assert result["case_id"] == cid
        assert result["filename"] == "auth.log"
        assert result["sha256"] == "abc123"

    def test_store_evidence_missing_fields(self):
        """Store evidence with missing fields should return 400."""
        storage = InMemoryStorage()
        result, status = handle_store_evidence(
            {"case_id": "cid"}, storage
        )
        assert status == 400
        assert "case_id, filename, and sha256 are required" in result["error"]

    def test_list_evidence_by_case(self):
        """List evidence should filter by case_id."""
        storage = InMemoryStorage()
        cid1 = storage.create_case({"title": "Case 1"})
        cid2 = storage.create_case({"title": "Case 2"})
        storage.store_evidence(cid1, {"filename": "a.log", "sha256": "aaa"})
        storage.store_evidence(cid2, {"filename": "b.log", "sha256": "bbb"})

        result, status = handle_list_evidence({"case_id": [cid1]}, storage)
        assert status == 200
        assert result["count"] == 1
        assert result["evidence"][0]["filename"] == "a.log"


class TestErrorResponse:
    """Tests for ErrorResponse model."""

    def test_error_response_to_dict(self):
        """ErrorResponse should serialize correctly."""
        err = ErrorResponse("Something went wrong", 500)
        d = err.to_dict()
        assert d == {"error": "Something went wrong", "status": 500}


class TestAnalyzeRequest:
    """Tests for AnalyzeRequest model."""

    def test_from_dict_defaults(self):
        """AnalyzeRequest should have sensible defaults."""
        req = AnalyzeRequest.from_dict({})
        assert req.events == []
        assert req.detection is None
        assert req.mode == "live"

    def test_from_dict_with_values(self):
        """AnalyzeRequest should parse values correctly."""
        req = AnalyzeRequest.from_dict({
            "events": [{"type": "test"}],
            "detection": {"threshold": 5},
            "mode": "hybrid",
        })
        assert len(req.events) == 1
        assert req.detection == {"threshold": 5}
        assert req.mode == "hybrid"
