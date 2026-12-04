"""Phase 7 tests: evidence-derived pilot tuning advisory."""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from cluestream.tuning import build_tuning_report, render_tuning_report


def _alert(alert_type, severity, confidence, **extra):
    base = {
        "alert_type": alert_type,
        "detection_rule": alert_type,
        "severity": severity,
        "confidence": confidence,
        "evidence_count": extra.pop("evidence_count", 3),
    }
    base.update(extra)
    return base


@pytest.fixture
def report():
    return {
        "scan_id": "SCAN-TEST",
        "summary": {"analysis_status": "SUCCESSFUL ANALYSIS"},
        "metrics": {
            "parsed_events": 100, "alerts": 6, "incidents": 2,
            "attack_chains": 1, "iocs": 4, "source_files": 2,
            "evidence_refs": 6, "malformed_events": 0,
        },
        "ingestion": {"ingestion_quality": 100.0, "parse_failures": 0},
        "detection_metrics": {"sigma": {"issues": ["rule X uses unsupported aggregation"]}},
        "alerts": [
            _alert("SSH_BRUTEFORCE", "HIGH", 85, source_ip="203.0.113.9",
                   occurrence_count=12),
            _alert("SSH_BRUTEFORCE", "HIGH", 80, source_ip="203.0.113.9",
                   occurrence_count=9),
            _alert("WEB_RECON", "LOW", 45, source_ip="198.51.100.7",
                   occurrence_count=14),
            _alert("WEB_RECON", "LOW", 50, source_ip="198.51.100.7",
                   occurrence_count=11),
            _alert("PORT_SCAN", "MEDIUM", 55, source_ip="10.0.0.20",
                   occurrence_count=6, evidence_count=1),
            _alert("UNMAPPED_DETECTOR", "MEDIUM", 70, username="svc_test"),
        ],
    }


class TestTuningReport:
    def test_observed_counts(self, report):
        result = build_tuning_report(report)
        observed = result["observed"]
        assert observed["parsed_events"] == 100
        assert observed["alerts"] == 6
        assert observed["ingestion_quality_pct"] == 100.0
        assert result["severity_breakdown"]["HIGH"] == 2
        assert result["severity_breakdown"]["LOW"] == 2

    def test_threshold_guidance_uses_config_keys(self, report):
        result = build_tuning_report(report)
        keys = {item["config_key"] for item in result["threshold_guidance"]}
        assert "detection.ssh_bruteforce.threshold" in keys
        assert "detection.web_recon.threshold" in keys
        assert "detection.port_scan.threshold" in keys
        assert all("HYPOTHESIS" in item["provenance"]
                   for item in result["threshold_guidance"])
        ssh = next(i for i in result["threshold_guidance"]
                   if i["detector"] == "SSH_BRUTEFORCE")
        assert ssh["observed_occurrence_min"] == 9
        assert ssh["observed_occurrence_max"] == 12

    def test_suppression_excludes_high_severity_sources(self, report):
        result = build_tuning_report(report)
        values = {(c["field"], c["value"]) for c in result["suppression_candidates"]}
        assert ("source_ip", "203.0.113.9") not in values
        assert ("source_ip", "198.51.100.7") in values
        assert all("INFERRED" in c["provenance"]
                   for c in result["suppression_candidates"])

    def test_coverage_gaps_and_fp_risk(self, report):
        result = build_tuning_report(report)
        assert any(g["type"] == "sigma_issue" for g in result["coverage_gaps"])
        fp = result["false_positive_risk"]
        assert fp["low_confidence_alerts"] == 3
        assert fp["single_evidence_alerts"] == 1
        assert 0 < fp["low_confidence_ratio_pct"] <= 100

    def test_status_and_quality_gaps(self, report):
        report["summary"]["analysis_status"] = "PARTIAL"
        report["ingestion"]["ingestion_quality"] = 85.0
        report["ingestion"]["parse_failures"] = 2
        result = build_tuning_report(report)
        types = {g["type"] for g in result["coverage_gaps"]}
        assert {"analysis_status", "ingestion_quality", "parse_failures"} <= types

    def test_deterministic(self, report):
        assert build_tuning_report(report) == build_tuning_report(report)

    def test_invalid_input(self):
        with pytest.raises(ValueError, match="canonical report"):
            build_tuning_report(["not", "a", "report"])

    def test_empty_report(self):
        result = build_tuning_report({})
        assert result["observed"]["alerts"] == 0
        assert result["false_positive_risk"]["low_confidence_ratio_pct"] == 0.0
        assert result["next_steps"]

    def test_render_contains_sections(self, report):
        text = render_tuning_report(build_tuning_report(report))
        for section in ("OBSERVED", "DETECTOR BREAKDOWN", "THRESHOLD REVIEW",
                        "SUPPRESSION CANDIDATES", "COVERAGE", "NEXT STEPS",
                        "PROVENANCE"):
            assert section in text


class TestTuneCLI:
    def test_tune_command(self, tmp_path):
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps({
            "scan_id": "CLI", "summary": {}, "metrics": {"parsed_events": 1},
            "alerts": [{"alert_type": "PORT_SCAN", "detection_rule": "PORT_SCAN",
                        "severity": "LOW", "confidence": 40,
                        "occurrence_count": 5, "source_ip": "192.0.2.5"}],
        }), encoding="utf-8")
        out = tmp_path / "out"
        result = subprocess.run(
            [sys.executable, "-m", "cluestream", "tune", str(report_path),
             "-o", str(out)],
            capture_output=True, text=True, check=True,
        )
        assert "CLUESTREAM PILOT TUNING ADVISORY" in result.stdout
        assert (out / "tuning_report.json").exists()
        assert (out / "tuning_report.txt").exists()
        saved = json.loads((out / "tuning_report.json").read_text(encoding="utf-8"))
        assert saved["observed"]["alerts"] == 1

    def test_tune_bad_input_exits_nonzero(self, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("[]", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-m", "cluestream", "tune", str(bad)],
            capture_output=True, text=True,
        )
        assert result.returncode != 0
