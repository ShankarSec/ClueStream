"""Regression tests for P0 and P1 correctness, security, and data-quality fixes."""
import gzip
import json
from pathlib import Path
from urllib.request import Request, urlopen
import threading

from cluestream.cache import CacheManager
from cluestream.detections.windows_advanced import detect_scheduled_task_creation
from cluestream.ioc import extract_iocs
from cluestream.redaction import redact_text
from cluestream.web.data import ReportStore
from cluestream.web.server import WebConfig, build_server


def test_cache_module_imports_and_initializes():
    cm = CacheManager()
    assert cm.get_stats()["backend"] == "memory"


def test_scheduled_task_detector_runs_without_name_error():
    events = [{
        "event_type": "sysmon_event_1",
        "raw": "2026-12-01 10:00:00 schtasks.exe /create /tn Backdoor",
        "extra": {"image": "C:\\Windows\\System32\\schtasks.exe"},
    }]
    alerts = detect_scheduled_task_creation(events)
    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "SCHEDULED_TASK_CREATED"


def test_redaction_preserves_mitre_phrases_and_redacts_secrets():
    assert redact_text("Brute Force: Password Spraying") == "Brute Force: Password Spraying"
    assert redact_text("Brute Force: Password Guessing") == "Brute Force: Password Guessing"
    assert "<redacted>" in redact_text("cli --password MySecret123")
    assert "<redacted>" in redact_text("password=TopSecretValue")
    assert "<redacted>" in redact_text('password "QuotedSecret"')


def test_ioc_extractor_filters_noise_domains_and_normalizes_hosts():
    events = [
        {"raw": "ASP.NET error on /default.aspx", "hostname": "web-prod-01:", "source_file": "a.log"},
        {"raw": "ServiceName=krbtgt/DOMAIN.EXAMPLE", "hostname": "dc01", "source_file": "a.log"},
        {"raw": "threatName=Trojan.Generic evil-c2.example.net", "hostname": "dc01", "source_file": "a.log"},
    ]
    iocs = extract_iocs(events)
    assert "ASP.NET" not in iocs["domains"]
    assert "DOMAIN.EXAMPLE" not in iocs["domains"]
    assert "Trojan.Generic" not in iocs["domains"]
    assert "evil-c2.example.net" in iocs["domains"]
    assert "web-prod-01" in iocs["hostnames"]
    assert "web-prod-01:" not in iocs["hostnames"]


def test_report_store_fixes_sha256_parsed_events_escaping_and_hosts(tmp_path: Path):
    rep_dir = tmp_path / "scan-1"
    rep_dir.mkdir()
    report = {
        "schema_version": "2.0",
        "scan_id": "scan-1",
        "ingestion": {"parsed_events": 120},
        "summary": {},
        "alerts": [
            {
                "alert_id": "A-1",
                "alert_type": "TEST",
                "name": "Rule 'One'",
                "severity": "HIGH",
                "confidence": 80,
                "affected_hosts": ["ips-perimeter-02"],
                "rationale": "Matched 'whoami' rule",
            },
            {
                "alert_id": "A-2",
                "alert_type": "TEST",
                "name": "Rule 'Two'",
                "severity": "HIGH",
                "confidence": 80,
                "affected_hosts": ["IPS-PERIMETER-02"],
                "rationale": "Duplicate host case",
            },
            {
                "alert_id": "A-3",
                "alert_type": "TEST",
                "name": "Rule 'Three'",
                "severity": "HIGH",
                "confidence": 80,
                "affected_hosts": ["web-prod-01:"],
                "rationale": "Trailing colon host",
            },
        ],
        "incidents": [],
        "iocs": {},
        "entity_graph": {},
        "timeline": [],
        "triage": {"items": []},
        "evidence": {
            "files": [{"filename": "sample.log", "sha256": "abc123def456"}],
            "workspace": {
                "grouped_records": [{
                    "group_id": "EVG-1",
                    "source_file": "sample.log",
                    "alert_type": "TEST",
                    "epistemic_status": "OBSERVED",
                    "conclusion": "Observed 'whoami'",
                }],
            },
        },
    }
    (rep_dir / "incident_report.json").write_text(json.dumps(report), encoding="utf-8")
    payload = ReportStore(tmp_path).payload
    assert payload["summary"]["parsedEvents"] == 120
    assert payload["EVIDENCE"][0]["hash"] == "abc123def456"
    assert "&#x27;" not in payload["DETECTIONS"][0]["reason"]
    assert payload["DETECTIONS"][0]["reason"] == "Matched 'whoami' rule"
    host_names = [h["name"] for h in payload["HOSTS_DATA"]]
    assert len(host_names) == 2
    assert "web-prod-01" in host_names


def test_web_server_emits_security_headers_and_supports_gzip(tmp_path: Path):
    cfg = WebConfig(host="127.0.0.1", port=0, root=tmp_path)
    server, _store, cfg = build_server(cfg)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        req = Request(f"http://127.0.0.1:{port}/", headers={"Accept-Encoding": "gzip"})
        with urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            assert resp.headers.get("X-Content-Type-Options") == "nosniff"
            assert resp.headers.get("X-Frame-Options") == "DENY"
            assert resp.headers.get("Content-Security-Policy")
            assert resp.headers.get("Content-Encoding") == "gzip"
            body = gzip.decompress(resp.read()).decode("utf-8")
            assert "CLUESTREAM" in body
    finally:
        server.shutdown()
        server.server_close()
