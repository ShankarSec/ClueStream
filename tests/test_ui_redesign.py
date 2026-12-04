"""Phase 7 UI redesign: banner, navigation, log and tuning endpoints."""
from __future__ import annotations

import json
import threading
from pathlib import Path
from urllib.request import Request, urlopen

from cluestream.web.server import WebConfig, build_server, current_credential


STATIC = Path(__file__).parents[1] / "cluestream" / "web" / "static"


class TestDesignAssets:
    def test_banner_is_packaged_and_referenced(self):
        banner = STATIC / "banner.png"
        assert banner.is_file() and banner.stat().st_size > 1000
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        assert html.count("/banner.png") == 2  # login hero + sidebar brand
        assert "Analyst sign in" in html
        assert "Evidence-led investigation" in html

    def test_navigation_includes_all_workspaces(self):
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        for page in ("overview", "investigations", "logs", "evidence",
                     "threat", "entities", "tuning", "live", "operations"):
            assert 'data-page="' + page + '"' in html
        assert "Log Explorer" in html
        assert "Tuning Advisor" in html
        assert "Live Monitor" in html

    def test_frontend_is_self_contained_and_compatible(self):
        js = (STATIC / "dashboard.js").read_text(encoding="utf-8")
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        combined = js + html
        assert "cdn.tailwindcss.com" not in combined
        assert "fonts.googleapis.com" not in combined
        assert "setInterval(" not in combined
        assert "TreeWalker" not in combined
        assert '["sessions", "◷", "Sessions"]' in js
        assert "window.__csWireAccessAndReports" in js
        for endpoint in ('"/api/mfa/setup"', '"/api/mfa/verify"', '"/api/users"',
                         '"/api/audit"', '"/api/exports"'):
            assert endpoint in js
        for workspace in ("Command Overview", "Investigations",
                          "Evidence & Integrity", "Threat Graph & ATT&CK",
                          "Entities & IOCs", "Reports, Access & Audit"):
            assert workspace in js
        assert "v6.0.0" not in combined
        assert "drawTrendChart" in js and "drawCategoryChart" in js
        assert "maxPoints=14" in js
        assert "ctx.rotate" not in js  # no cramped rotated tactic labels
        assert "=max(" not in js  # bare max() is a runtime error in the browser
        for tab in ("domains", "hashes", "files", "iocs"):
            assert '"' + tab + '"' in js
        assert "Domains & URLs" in js and "Files & Paths" in js


def _report() -> dict:
    return {
        "schema_version": "2.0",
        "scan_id": "ui-scan",
        "summary": {"analysis_status": "SUCCESSFUL ANALYSIS", "parsed_events": 2},
        "metrics": {"parsed_events": 2, "alerts": 1, "incidents": 1},
        "ingestion": {"ingestion_quality": 100.0, "parse_failures": 0},
        "detection_metrics": {"sigma": {"issues": []}},
        "alerts": [{
            "alert_id": "A-1", "alert_type": "SSH_BRUTEFORCE",
            "detection_rule": "SSH_BRUTEFORCE", "name": "Brute force",
            "severity": "HIGH", "confidence": 80, "occurrence_count": 5,
            "timestamp": "2026-01-15T00:00:00+00:00",
            "source_ip": "203.0.113.5", "username": "root",
            "evidence": [{
                "raw_line": "Jan 15 00:00:00 host sshd[1]: Failed password for root from 203.0.113.5",
                "timestamp": "2026-01-15T00:00:00+00:00",
                "event_type": "authentication_failure",
                "source_ip": "203.0.113.5", "username": "root",
            }],
        }],
        "incidents": [], "iocs": {}, "entity_graph": {}, "timeline": [],
        "triage": {"items": []},
        "evidence": {"files": [], "workspace": {"grouped_records": []}},
        "cognitive_investigation": {"stories": []},
    }


class TestNewEndpoints:
    def test_logs_and_tune_endpoints_and_banner_static(self, tmp_path):
        reports = tmp_path / "reports" / "ui-scan"
        reports.mkdir(parents=True)
        (reports / "incident_report.json").write_text(
            json.dumps(_report()), encoding="utf-8"
        )
        config = WebConfig(host="127.0.0.1", port=0, root=tmp_path,
                           reports_dir=tmp_path / "reports",
                           state_dir=tmp_path / "state")
        server, _store, _ = build_server(config)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"

            with urlopen(Request(base + "/banner.png"), timeout=5) as response:
                assert response.status == 200
                assert response.read().startswith(b"\x89PNG")
                assert response.headers.get("Content-Type", "").startswith("image/png")

            credential = current_credential()
            login_req = Request(base + "/api/login", data=json.dumps({
                "username": credential.username, "password": credential.password
            }).encode(), headers={"Content-Type": "application/json"}, method="POST")
            with urlopen(login_req, timeout=5) as response:
                json.loads(response.read())
                cookie = response.headers.get("Set-Cookie").split(";", 1)[0]
            headers = {"Cookie": cookie}

            with urlopen(Request(base + "/api/logs?scan=ui-scan", headers=headers),
                         timeout=5) as response:
                logs = json.loads(response.read())
            assert logs["total"] >= 1
            assert any("Failed password" in item["raw"] for item in logs["logs"])
            assert logs["facets"]["severity"]

            with urlopen(Request(base + "/api/tune?scan=ui-scan", headers=headers),
                         timeout=5) as response:
                tune = json.loads(response.read())
            assert tune["available"] is True
            assert tune["advisory"]["observed"]["alerts"] == 1
            assert tune["advisory"]["threshold_guidance"]

            with urlopen(Request(base + "/api/tune?scan=missing", headers=headers),
                         timeout=5) as response:
                assert json.loads(response.read())["available"] is False
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_new_endpoints_require_authentication(self, tmp_path):
        config = WebConfig(host="127.0.0.1", port=0, root=tmp_path,
                           reports_dir=tmp_path / "reports",
                           state_dir=tmp_path / "state")
        server, _store, _ = build_server(config)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            for endpoint in ("/api/logs", "/api/tune"):
                try:
                    urlopen(base + endpoint, timeout=5)
                    assert False, endpoint + " should require authentication"
                except Exception as exc:
                    assert getattr(exc, "code", None) in (401, 403)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
