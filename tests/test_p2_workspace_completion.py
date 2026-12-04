"""Regression coverage for P2 scan isolation and nested report downloads."""
import json
import threading
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

from cluestream.web.data import ReportStore
from cluestream.web.server import WebConfig, build_server, current_credential


def _report(scan_id: str, incident_id: str, title: str, parsed: int) -> dict:
    return {
        "schema_version": "2.0",
        "scan_id": scan_id,
        "summary": {"parsed_events": parsed},
        "metrics": {"parsed_events": parsed},
        "alerts": [],
        "incidents": [{
            "incident_id": incident_id,
            "title": title,
            "priority": "HIGH",
            "confidence": 0.8,
            "affected_users": [title.lower()],
            "affected_hosts": [scan_id + "-host"],
            "status": "open",
            "mitre_techniques": [],
        }],
        "iocs": {},
        "entity_graph": {},
        "timeline": [],
        "triage": {"items": []},
        "evidence": {"files": [], "workspace": {"grouped_records": []}},
        "cognitive_investigation": {"stories": []},
    }


def test_dashboard_payload_and_search_are_scan_scoped(tmp_path: Path) -> None:
    for scan, incident, title, parsed in (
        ("scan-a", "INC-A", "Alpha incident", 11),
        ("scan-b", "INC-B", "Bravo incident", 22),
    ):
        folder = tmp_path / scan
        folder.mkdir()
        (folder / "incident_report.json").write_text(
            json.dumps(_report(scan, incident, title, parsed)), encoding="utf-8"
        )

    store = ReportStore(tmp_path)
    payload = store.payload_for_scan("scan-b")
    assert payload["activeScanId"] == "scan-b"
    assert payload["scanIds"] == ["scan-a", "scan-b"]
    assert payload["summary"]["parsedEvents"] == 22
    assert [row[0] for row in payload["INCIDENTS"]] == ["INC-B"]
    assert payload["incidentScans"] == {"INC-B": "scan-b"}
    bravo_results = store.search_for_scan("Bravo", "scan-b")
    assert any(r["target"] == "INC-B" for r in bravo_results)
    assert store.search_for_scan("Alpha", "scan-b") == []


def test_nested_report_exports_and_download_are_authenticated_and_safe(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    nested = reports / "scan-a"
    nested.mkdir(parents=True)
    content = json.dumps(_report("scan-a", "INC-A", "Alpha incident", 11)).encode()
    (nested / "incident_report.json").write_bytes(content)

    config = WebConfig(host="127.0.0.1", port=0, root=tmp_path,
                       reports_dir=reports, state_dir=tmp_path / "state")
    server, _store, _ = build_server(config)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        credential = current_credential()
        login_req = Request(base + "/api/login", data=json.dumps({
            "username": credential.username, "password": credential.password
        }).encode(), headers={"Content-Type": "application/json"}, method="POST")
        with urlopen(login_req, timeout=5) as response:
            login = json.loads(response.read())
            cookie = response.headers.get("Set-Cookie").split(";", 1)[0]
        assert login["authenticated"] is True

        headers = {"Cookie": cookie}
        with urlopen(Request(base + "/api/exports", headers=headers), timeout=5) as response:
            exports = json.loads(response.read())["exports"]
        assert any(item["name"] == "scan-a/incident_report.json" for item in exports)

        url = base + "/api/download/" + quote("scan-a/incident_report.json", safe="")
        with urlopen(Request(url, headers=headers), timeout=5) as response:
            assert response.status == 200
            assert response.read() == content

        traversal = Request(base + "/api/download/%2e%2e%2foutside.json", headers=headers)
        try:
            urlopen(traversal, timeout=5)
            assert False, "path traversal unexpectedly succeeded"
        except HTTPError as exc:
            assert exc.code == 404

        clear = Request(base + "/api/clear", data=b"{}", headers={
            **headers, "X-CSRF-Token": login["csrfToken"],
            "Content-Type": "application/json",
        }, method="POST")
        with urlopen(clear, timeout=5) as response:
            assert json.loads(response.read())["cleared"] >= 1
        assert not (nested / "incident_report.json").exists()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_primary_dashboard_has_no_treewalker_or_interval_prototype_polling() -> None:
    static = Path(__file__).parents[1] / "cluestream" / "web" / "static"
    js = (static / "dashboard.js").read_text(encoding="utf-8")
    html = (static / "index.html").read_text(encoding="utf-8")
    assert "TreeWalker" not in js + html
    assert "setInterval(" not in js + html
    assert "cdn.tailwindcss.com" not in js + html
    assert "fonts.googleapis.com" not in js + html
    assert "window.__csWireAccessAndReports" in js
    for workspace in (
        "Command Overview", "Investigations", "Evidence & Integrity",
        "Threat Graph & ATT&CK", "Entities & IOCs", "Reports, Access & Audit",
    ):
        assert workspace in js
    assert "v6.0.0" not in js + html and "v6.0" not in js + html
    assert '"/api/mfa/setup"' in js
    assert '"/api/mfa/verify"' in js
    assert '"/api/users"' in js
    assert '"/api/audit"' in js
    assert '"/api/exports"' in js


def test_access_workspace_mfa_users_audit_and_live_endpoints(tmp_path: Path) -> None:
    from urllib.request import Request, urlopen
    from cluestream.web.server import totp_generate_code

    config = WebConfig(host="127.0.0.1", port=0, root=tmp_path,
                       reports_dir=tmp_path / "reports", state_dir=tmp_path / "state")
    server, _store, _ = build_server(config)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        credential = current_credential()

        def request(path: str, method: str = "GET", body=None, headers=None):
            req = Request(base + path, data=(json.dumps(body).encode() if body is not None else None),
                          headers=headers or {}, method=method)
            return urlopen(req, timeout=5)

        with request("/api/login", "POST", {
            "username": credential.username, "password": credential.password
        }, {"Content-Type": "application/json"}) as response:
            login = json.loads(response.read())
            cookie = response.headers.get("Set-Cookie").split(";", 1)[0]
        csrf = login["csrfToken"]
        auth = {"Cookie": cookie}
        write_headers = {**auth, "X-CSRF-Token": csrf, "Content-Type": "application/json"}

        with request("/api/session", headers=auth) as response:
            session = json.loads(response.read())
        assert session["role"] == "Admin"

        with request("/api/workspace", "POST", {"triage": {"INC-A": {"status": "In Progress"}}}, write_headers) as response:
            assert json.loads(response.read())["saved"] is True
        with request("/api/workspace", headers=auth) as response:
            assert json.loads(response.read())["triage"]["INC-A"]["status"] == "In Progress"

        with request("/api/users", "POST", {
            "username": "analyst1", "password": "Passw0rd!Secure2026", "role": "Auditor"
        }, write_headers) as response:
            assert json.loads(response.read())["created"]["role"] == "Auditor"
        with request("/api/users", headers=auth) as response:
            assert any(u["username"] == "analyst1" and u["role"] == "Auditor"
                       for u in json.loads(response.read())["users"])

        with request("/api/mfa/setup", "POST", {}, write_headers) as response:
            setup = json.loads(response.read())
        assert setup["mfa_secret"] and setup["provisioning_uri"].startswith("otpauth://")
        code = totp_generate_code(setup["mfa_secret"])
        with request("/api/mfa/verify", "POST", {
            "username": credential.username, "code": code
        }, {"Content-Type": "application/json"}) as response:
            verified = json.loads(response.read())
            new_cookie = response.headers.get("Set-Cookie").split(";", 1)[0]
        assert verified["authenticated"] is True
        auth = {"Cookie": new_cookie}

        with request("/api/audit", headers=auth) as response:
            assert response.status == 200
            assert json.loads(response.read())["records"]
        for endpoint in ("/api/live/alerts", "/api/live/status", "/api/live/mode"):
            with request(endpoint, headers=auth) as response:
                assert response.status == 200
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_startup_admin_mfa_secret_survives_server_restart_and_enforces_login(tmp_path: Path) -> None:
    from cluestream.web.server import totp_generate_code

    config = WebConfig(host="127.0.0.1", port=0, root=tmp_path,
                       reports_dir=tmp_path / "reports", state_dir=tmp_path / "state")

    first, _, _ = build_server(config)
    first_thread = threading.Thread(target=first.serve_forever, daemon=True)
    first_thread.start()
    try:
        base = f"http://127.0.0.1:{first.server_address[1]}"
        credential = current_credential()
        login = Request(base + "/api/login", data=json.dumps({
            "username": "admin", "password": credential.password
        }).encode(), headers={"Content-Type": "application/json"}, method="POST")
        with urlopen(login, timeout=5) as response:
            auth = json.loads(response.read())
            cookie = response.headers.get("Set-Cookie").split(";", 1)[0]
        setup = Request(base + "/api/mfa/setup", data=b"{}", headers={
            "Cookie": cookie, "X-CSRF-Token": auth["csrfToken"],
            "Content-Type": "application/json",
        }, method="POST")
        with urlopen(setup, timeout=5) as response:
            secret = json.loads(response.read())["mfa_secret"]
    finally:
        first.shutdown()
        first.server_close()
        first_thread.join(timeout=3)

    secret_file = config.state_dir / "mfa_secrets.json"
    assert secret_file.is_file()
    assert secret_file.stat().st_mode & 0o777 == 0o600

    second, _, _ = build_server(config)
    second_thread = threading.Thread(target=second.serve_forever, daemon=True)
    second_thread.start()
    try:
        base = f"http://127.0.0.1:{second.server_address[1]}"
        credential = current_credential()
        login = Request(base + "/api/login", data=json.dumps({
            "username": "admin", "password": credential.password
        }).encode(), headers={"Content-Type": "application/json"}, method="POST")
        with urlopen(login, timeout=5) as response:
            challenge = json.loads(response.read())
        assert challenge["mfa_required"] is True
        verify = Request(base + "/api/mfa/verify", data=json.dumps({
            "username": "admin", "code": totp_generate_code(secret)
        }).encode(), headers={"Content-Type": "application/json"}, method="POST")
        with urlopen(verify, timeout=5) as response:
            assert json.loads(response.read())["authenticated"] is True
    finally:
        second.shutdown()
        second.server_close()
        second_thread.join(timeout=3)
