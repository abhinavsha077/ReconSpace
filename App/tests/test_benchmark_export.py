import json
import pytest

from reconspace.benchmark.export import (
    export_findings_csv,
    export_report_html,
    export_report_json,
    sanitize_csv_cell,
)
from reconspace.benchmark.models import (
    AssessmentResult,
    AssessmentStatus,
    BenchmarkReport,
    BenchmarkScore,
    Provenance,
    SemanticState,
)


class TestBenchmarkExport:
    def test_sanitize_csv_cell_prevents_injection(self):
        assert sanitize_csv_cell("Normal Text") == "Normal Text"
        assert sanitize_csv_cell("=cmd|'/C calc'!A0") == "'=cmd|'/C calc'!A0"
        assert sanitize_csv_cell("+12345") == "'+12345"
        assert sanitize_csv_cell("-12345") == "'-12345"
        assert sanitize_csv_cell("@SUM(1,2)") == "'@SUM(1,2)"
        assert sanitize_csv_cell(None) == ""

    def test_export_report_json_and_redaction(self):
        assessments = [
            AssessmentResult(
                id="a1", rule_id="recon.test", control_id="c1", requirement_id="req1", profile_id="p",
                title="Test Finding", description="desc", category="network", dimension="security",
                severity="high", weight=5, status=AssessmentStatus.PASS,
                provenance=Provenance.EXPLICIT_POLICY, semantic_state=SemanticState.EXPLICIT_POLICY,
                observed=1, expected=1,
            )
        ]
        context = {"hostname": "SECRET-PC", "username": "JohnDoe", "os_family": "windows11"}
        report = BenchmarkReport(
            schema_version="1.0.0",
            engine_version="1.0.0",
            catalog_hash="testhash",
            scoring_version="1.0.0",
            report_id="rpt_123",
            scan_id="scan_123",
            created_at="2026-11-02T00:00:00Z",
            completed_at=None,
            duration_ms=50.0,
            mode="effective",
            status="complete",
            context=context,
            profiles=["cis-win11-v3-l1"],
            scores=BenchmarkScore(100.0, 100.0, "A+", False, 5, 0, 0, 5, 5),
            assessments=assessments,
            evidence={},
        )

        exported_str = export_report_json(report, redact=True)
        data = json.loads(exported_str)
        assert data["report_id"] == "rpt_123"
        assert data["context"]["hostname"] == "[REDACTED]"
        assert data["context"]["username"] == "[REDACTED]"
        assert data["context"]["os_family"] == "windows11"

    def test_export_findings_csv(self):
        assessments = [
            AssessmentResult(
                id="a1", rule_id="recon.test", control_id="c1", requirement_id="req1", profile_id="p",
                title="=MALICIOUS_CSV_TITLE", description="desc", category="network", dimension="security",
                severity="critical", weight=10, status=AssessmentStatus.FAIL,
                provenance=Provenance.EXPLICIT_POLICY, semantic_state=SemanticState.MISCONFIGURED,
                observed=0, expected=1,
            )
        ]
        report = BenchmarkReport(
            schema_version="1.0.0",
            engine_version="1.0.0",
            catalog_hash="testhash",
            scoring_version="1.0.0",
            report_id="rpt_123",
            scan_id="scan_123",
            created_at="",
            completed_at=None,
            duration_ms=10.0,
            mode="effective",
            status="complete",
            context={},
            profiles=["p"],
            scores=BenchmarkScore(0.0, 100.0, "F", False, 0, 10, 0, 10, 10),
            assessments=assessments,
            evidence={},
        )
        csv_text = export_findings_csv(report)
        assert "Profile ID,Rule ID,Requirement ID,Title" in csv_text
        # Malicious prefix neutralized
        assert "'=MALICIOUS_CSV_TITLE" in csv_text

    def test_export_report_html(self):
        assessments = [
            AssessmentResult(
                id="a1", rule_id="recon.test", control_id="c1", requirement_id="req1", profile_id="p",
                title="Test Audit Item", description="desc", category="network", dimension="security",
                severity="high", weight=5, status=AssessmentStatus.PASS,
                provenance=Provenance.EXPLICIT_POLICY, semantic_state=SemanticState.EXPLICIT_POLICY,
                observed=1, expected=1,
            )
        ]
        report = BenchmarkReport(
            schema_version="1.0.0",
            engine_version="1.0.0",
            catalog_hash="hash123",
            scoring_version="1.0.0",
            report_id="rpt_123",
            scan_id="scan_123",
            created_at="2026-11-02T00:00:00Z",
            completed_at=None,
            duration_ms=10.0,
            mode="effective",
            status="complete",
            context={},
            profiles=["cis-win11-v3-l1"],
            scores=BenchmarkScore(100.0, 100.0, "A+", False, 5, 0, 0, 5, 5),
            assessments=assessments,
            evidence={},
        )
        html_text = export_report_html(report)
        assert "<!DOCTYPE html>" in html_text
        assert "Windows Audit & Benchmark Inspection Report" in html_text
        assert "100.0%" in html_text
        assert "Grade A+" in html_text or "A+" in html_text
        assert "Test Audit Item" in html_text
