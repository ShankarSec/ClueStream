"""Regression tests for dashboard data isolation and report refresh."""
import json
from pathlib import Path

from cluestream.web.data import ReportStore


def _report(scan_id: str) -> dict:
    return {
        "schema_version": "2.0",
        "scan_id": scan_id,
        "summary": {"parsed_events": 1},
        "alerts": [],
        "incidents": [],
        "iocs": {},
        "entity_graph": {},
        "timeline": [],
        "triage": {"items": []},
        "evidence": {"files": []},
    }


def test_empty_reports_directory_has_no_stale_dashboard_records(tmp_path: Path) -> None:
    payload = ReportStore(tmp_path).payload
    for key in (
        "INCIDENTS", "USERS_DATA", "HOSTS_DATA", "IP_DATA", "PROCESSES_DATA",
        "DETECTIONS", "IOC_DATA", "RELATIONSHIPS", "TECHNIQUES", "sessions",
        "alerts", "attackChains", "stories", "EVIDENCE",
    ):
        assert payload[key] == []
    assert payload["summary"]["incidents"] == 0
    assert payload["summary"]["scanCount"] == 0


def test_refresh_picks_up_new_report_and_clears_deleted_report(tmp_path: Path) -> None:
    store = ReportStore(tmp_path)
    report_dir = tmp_path / "scan-001"
    report_dir.mkdir()
    report_file = report_dir / "incident_report.json"
    report_file.write_text(json.dumps(_report("scan-001")), encoding="utf-8")

    store.refresh()
    assert store.payload["scanIds"] == ["scan-001"]
    assert store.payload["summary"]["scanCount"] == 1

    report_file.unlink()
    store.refresh()
    assert store.payload["scanIds"] == []
    assert store.payload["summary"]["scanCount"] == 0


def test_dashboard_navigation_exposes_sessions_but_not_multi_agent_review() -> None:
    static = Path(__file__).parents[1] / "cluestream" / "web" / "static"
    dashboard = (static / "dashboard.js").read_text(encoding="utf-8")
    index = (static / "index.html").read_text(encoding="utf-8")
    assert '["sessions", "◷", "Sessions"]' in dashboard
    assert "Multi-Agent Review" not in dashboard
    assert "Multi-Agent Review" not in index
