import threading
import pytest

from reconspace.benchmark.engine import (
    collect_system_context,
    is_admin_elevated,
    run_benchmark_audit,
)


class TestBenchmarkEngine:
    def test_collect_system_context(self):
        ctx = collect_system_context()
        assert "os_name" in ctx
        assert "architecture" in ctx
        assert "is_elevated" in ctx
        assert "os_family" in ctx

    def test_run_benchmark_audit_cis(self):
        report = run_benchmark_audit(["cis-win11-v3-l1"], mode="effective", include_elevated=False)
        assert report.schema_version == "1.0.0"
        assert report.status == "complete"
        assert report.mode == "effective"
        assert len(report.profiles) == 1
        assert "cis-win11-v3-l1" in report.profiles
        assert len(report.assessments) > 10
        assert report.scores is not None
        assert report.duration_ms > 0

    def test_run_benchmark_audit_privacy(self):
        report = run_benchmark_audit(["recon-privacy-v1"], mode="effective", include_elevated=False)
        assert report.status == "complete"
        assert len(report.assessments) >= 8
        rule_ids = [a.rule_id for a in report.assessments]
        assert "recon.privacy.telemetry_level" in rule_ids
        assert "recon.privacy.advertising_id" in rule_ids

    def test_run_benchmark_audit_cancellation(self):
        cancel_evt = threading.Event()
        cancel_evt.set()  # Cancel immediately
        report = run_benchmark_audit(["cis-win11-v3-l1"], mode="effective", cancel_event=cancel_evt)
        assert report.status == "cancelled"
