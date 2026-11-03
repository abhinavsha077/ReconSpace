import pytest

from reconspace.benchmark.models import (
    AssessmentResult,
    AssessmentStatus,
    BenchmarkReport,
    BenchmarkScore,
    Provenance,
    SemanticState,
)
from reconspace.benchmark.remediation import build_remediation_plan


class TestBenchmarkRemediation:
    def test_build_remediation_plan(self):
        assessments = [
            AssessmentResult(
                id="a1", rule_id="recon.uac.enablelua", control_id="c1", requirement_id="req1", profile_id="p",
                title="Enable UAC", description="desc", category="access_auth", dimension="security",
                severity="critical", weight=10, status=AssessmentStatus.FAIL,
                provenance=Provenance.EXPLICIT_POLICY, semantic_state=SemanticState.MISCONFIGURED,
                observed=0, expected=1, remediation_eligible=True,
                remediation={
                    "recipe_id": "uac_fix",
                    "mode": "copy_only",
                    "risk": "medium",
                    "requires_elevation": True,
                    "restart": "os",
                    "reversible": True,
                    "impact": "Enables UAC prompts",
                    "powershell_script": "Set-ItemProperty ...",
                    "reg_script": "Windows Registry ...",
                    "conflicts_with": ["other.conflicting.rule"],
                },
            ),
            AssessmentResult(
                id="a2", rule_id="other.conflicting.rule", control_id="c2", requirement_id="req2", profile_id="p",
                title="Conflicting rule", description="desc", category="access_auth", dimension="security",
                severity="low", weight=1, status=AssessmentStatus.FAIL,
                provenance=Provenance.EXPLICIT_POLICY, semantic_state=SemanticState.MISCONFIGURED,
                observed=0, expected=1, remediation_eligible=True,
                remediation={
                    "recipe_id": "conflict_fix",
                    "mode": "manual",
                    "risk": "low",
                    "requires_elevation": False,
                    "restart": "none",
                    "reversible": True,
                    "impact": "Test",
                    "manual_steps": "Manual step",
                    "conflicts_with": [],
                },
            ),
        ]

        report = BenchmarkReport(
            schema_version="1.0.0",
            engine_version="1.0.0",
            catalog_hash="hash",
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
            scores=BenchmarkScore(None, None, "N/A", False, 0, 0, 0, 0, 0),
            assessments=assessments,
            evidence={},
        )

        plan = build_remediation_plan(report)
        assert plan.total_actions == 2
        assert plan.requires_elevation is True
        assert "os" in plan.restarts_required
        assert len(plan.plan_hash) == 64
        # Conflict identified between recon.uac.enablelua and other.conflicting.rule
        assert len(plan.conflicts_identified) > 0
        action1 = next(a for a in plan.actions if a.rule_id == "recon.uac.enablelua")
        assert action1.powershell_script == "Set-ItemProperty ..."
        assert action1.reg_script == "Windows Registry ..."
