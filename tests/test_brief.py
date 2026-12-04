"""Tests for the human-readable PDF/DOCX incident brief."""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from cluestream.brief import build_brief, save_brief_docx, save_brief_pdf


REPORT = {
    "schema_version": "2.0",
    "scan_id": "BRIEF-TEST",
    "summary": {"analysis_status": "SUCCESSFUL ANALYSIS", "overall_risk": "HIGH",
                "alert_count": 2, "incident_count": 1, "parsed_events": 4},
    "metrics": {"parsed_events": 4},
    "risk_score": {"risk_score": 72.5, "max_score": 100, "classification": "HIGH"},
    "alerts": [
        {"alert_type": "SSH_BRUTEFORCE", "name": "SSH brute force", "severity": "HIGH",
         "confidence": 88,
         "description": "Five failed SSH logins from 203.0.113.45 followed by success",
         "rationale": "Repeated failures then acceptance strongly suggests a successful brute-force attack.",
         "recommendation": "Block source IP. Reset the affected account and enable MFA immediately.",
         "evidence": [{"raw_line": "Jan 15 00:01:02 host sshd[1]: Failed password for admin from 203.0.113.45"}]},
        {"alert_type": "WEB_RECON", "name": "Web reconnaissance", "severity": "MEDIUM",
         "confidence": 61, "description": "Repeated probing of /admin and /.git paths",
         "rationale": "Automated path probing from a single source.",
         "recommendation": "Rate-limit the source and review web access logs.", "evidence": []},
    ],
    "incidents": [{"incident_id": "INC-1", "title": "Successful SSH compromise",
                   "summary": "An administrator account was compromised after five failures.",
                   "affected_hosts": ["web-01"], "affected_users": ["admin"]}],
    "attack_chains": [{"chain_id": "CHAIN-1", "summary": "Reconnaissance then credential access",
                       "observed_stages": ["Discovery", "Credential Access"]}],
    "mitre_coverage": {"technique_heatmap": {
        "T1110": {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access", "count": 2}}},
    "iocs": {"unique_total": 2, "ioc_details": {
        "ip:203.0.113.45": {"type": "ip", "value": "203.0.113.45", "alert_linked": True, "occurrences": 5},
        "domain:example.net": {"type": "domain", "value": "example.net", "alert_linked": False, "occurrences": 1}}},
    "triage": {"items": []},
    "timer": [],
    "evidence": {"verified": True, "files": [{"filename": "auth.log", "sha256": "abc123"}]},
}


class TestBuildBrief:
    def test_structure_and_full_content(self):
        brief = build_brief(REPORT)
        glance = dict(brief["glance"])
        assert glance["Alerts"] == "2"
        assert glance["Overall risk"] == "HIGH"
        assert brief["happened"][0][0] == "Successful SSH compromise"
        assert "administrator account was compromised" in brief["happened"][0][1]
        first = brief["findings"][0]
        assert first["severity"] == "HIGH"
        assert first["action"] == "Block source IP. Reset the affected account and enable MFA immediately."
        assert first["evidence"] == [
            "Jan 15 00:01:02 host sshd[1]: Failed password for admin from 203.0.113.45"
        ]
        assert brief["techniques"][0][0] == "T1110"
        assert brief["indicators"][0][2] == "Yes"
        assert brief["chains"][0][2] == "Discovery, Credential Access"
        assert any("Block source IP" in step for step in brief["next_steps"])
        assert brief["sources"] == ["auth.log"]

    def test_invalid_input(self):
        with pytest.raises(ValueError, match="canonical report"):
            build_brief("not a report")

    def test_empty_report(self):
        brief = build_brief({})
        assert brief["glance"]
        assert brief["next_steps"]


class TestBriefFiles:
    def test_pdf_and_docx_contain_full_text(self, tmp_path):
        brief = build_brief(REPORT)
        pdf_path = tmp_path / "brief.pdf"
        docx_path = tmp_path / "brief.docx"
        save_brief_pdf(brief, str(pdf_path))
        save_brief_docx(brief, str(docx_path))
        assert pdf_path.stat().st_size > 5000
        assert docx_path.stat().st_size > 5000

        from pypdf import PdfReader
        pdf_text = "\n".join(p.extract_text() or "" for p in PdfReader(str(pdf_path)).pages)
        for needle in ("INCIDENT BRIEF", "AT A GLANCE", "KEY FINDINGS",
                       "Successful SSH compromise",
                       "Block source IP. Reset the affected account and enable MFA immediately.",
                       "Failed password for admin from 203.0.113.45", "T1110",
                       "RECOMMENDED NEXT STEPS", "EVIDENCE & INTEGRITY"):
            assert needle in pdf_text, needle

        from docx import Document
        doc = Document(str(docx_path))
        docx_text = "\n".join(p.text for p in doc.paragraphs)
        docx_text += "\n".join(c.text for t in doc.tables for r in t.rows for c in r.cells)
        for needle in ("INCIDENT BRIEF", "AT A GLANCE", "KEY FINDINGS",
                       "Successful SSH compromise", "Block source IP", "T1110",
                       "RECOMMENDED NEXT STEPS"):
            assert needle in docx_text, needle

    def test_cli_both_formats(self, tmp_path):
        source = tmp_path / "report.json"
        source.write_text(json.dumps(REPORT), encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-m", "cluestream", "brief", str(source),
             "--format", "both", "-o", str(tmp_path / "out")],
            capture_output=True, text=True, check=True,
        )
        assert "PDF brief" in result.stdout and "DOCX brief" in result.stdout
        assert (tmp_path / "out.pdf").is_file()
        assert (tmp_path / "out.docx").is_file()

    def test_cli_bad_report_exits_nonzero(self, tmp_path):
        source = tmp_path / "bad.json"
        source.write_text("[]", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-m", "cluestream", "brief", str(source)],
            capture_output=True, text=True,
        )
        assert result.returncode != 0
