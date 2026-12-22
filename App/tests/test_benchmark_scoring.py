import pytest

from reconspace.benchmark.models import (
    AssessmentResult,
    AssessmentStatus,
    Category,
    Provenance,
    SemanticState,
    Severity,
)
from reconspace.benchmark.scoring import compute_grade, compute_scores


class TestBenchmarkScoring:
    def test_prd_scoring_example(self):
        """Test exact PRD §8.1 example:

        P=70, F=10, elevation-needed=15, unknown=5, not-applicable=8
        -> 87.5% compliance, 80.0% coverage.
        """
        assessments = [
            # 70 weight pass
            AssessmentResult(
                id="p1", rule_id="r1", control_id="c1", requirement_id="req1", profile_id="p",
                title="P1", description="", category="hardware_vbs", dimension="security",
                severity="critical", weight=70, status=AssessmentStatus.PASS,
                provenance=Provenance.EXPLICIT_POLICY, semantic_state=SemanticState.EXPLICIT_POLICY,
                observed=1, expected=1,
            ),
            # 10 weight fail
            AssessmentResult(
                id="f1", rule_id="rf1", control_id="cf1", requirement_id="req2", profile_id="p",
                title="F1", description="", category="hardware_vbs", dimension="security",
                severity="critical", weight=10, status=AssessmentStatus.FAIL,
                provenance=Provenance.EXPLICIT_POLICY, semantic_state=SemanticState.MISCONFIGURED,
                observed=0, expected=1,
            ),
            # 15 weight elevation needed
            AssessmentResult(
                id="e1", rule_id="re1", control_id="ce1", requirement_id="req3", profile_id="p",
                title="E1", description="", category="access_auth", dimension="security",
                severity="high", weight=15, status=AssessmentStatus.REQUIRES_ELEVATION,
                provenance=Provenance.NONE, semantic_state=None,
                observed=None, expected=1,
            ),
            # 5 weight unknown
            AssessmentResult(
                id="u1", rule_id="ru1", control_id="cu1", requirement_id="req4", profile_id="p",
                title="U1", description="", category="network", dimension="security",
                severity="medium", weight=5, status=AssessmentStatus.UNKNOWN,
                provenance=Provenance.NONE, semantic_state=None,
                observed=None, expected=1,
            ),
            # 8 weight not applicable
            AssessmentResult(
                id="na1", rule_id="rna1", control_id="cna1", requirement_id="req5", profile_id="p",
                title="NA1", description="", category="privacy_bloat", dimension="privacy",
                severity="low", weight=8, status=AssessmentStatus.NOT_APPLICABLE,
                provenance=Provenance.NONE, semantic_state=None,
                observed=None, expected=1,
            ),
        ]

        scores = compute_scores(assessments)
        assert scores.pass_weight == 70
        assert scores.fail_weight == 10
        assert scores.unresolved_weight == 20  # 15 + 5
        assert scores.evaluated_weight == 80  # 70 + 10
        assert scores.total_applicable_weight == 100  # 80 + 20

        # Weighted compliance = 100 * 70 / 80 = 87.5%
        assert scores.compliance_pct == 87.5
        # Weighted coverage = 100 * 80 / 100 = 80.0%
        assert scores.coverage_pct == 80.0
        # Grade B (80 <= 87.5 < 90), provisional because coverage < 90%
        assert scores.grade == "B"
        assert scores.provisional is True
        assert scores.critical_gap_count == 1

    def test_grade_boundaries(self):
        assert compute_grade(100.0, 95.0) == ("A+", False)
        assert compute_grade(98.0, 92.0) == ("A+", False)
        assert compute_grade(97.9, 92.0) == ("A", False)
        assert compute_grade(90.0, 91.0) == ("A", False)
        assert compute_grade(89.9, 90.0) == ("B", False)
        assert compute_grade(80.0, 90.0) == ("B", False)
        assert compute_grade(79.9, 90.0) == ("C", False)
        assert compute_grade(65.0, 90.0) == ("C", False)
        assert compute_grade(64.9, 90.0) == ("F", False)
        assert compute_grade(99.0, 85.0) == ("A+", True)  # provisional
        assert compute_grade(99.0, 45.0) == ("Insufficient Coverage", False)  # coverage < 50%

    def test_category_scores_aggregation(self):
        assessments = [
            AssessmentResult(
                id="c1", rule_id="r1", control_id="c1", requirement_id="req1", profile_id="p",
                title="H1", description="", category="hardware_vbs", dimension="security",
                severity="high", weight=5, status=AssessmentStatus.PASS,
                provenance=Provenance.EXPLICIT_POLICY, semantic_state=SemanticState.EXPLICIT_POLICY,
                observed=1, expected=1,
            ),
            AssessmentResult(
                id="c2", rule_id="r2", control_id="c2", requirement_id="req2", profile_id="p",
                title="H2", description="", category="hardware_vbs", dimension="security",
                severity="high", weight=5, status=AssessmentStatus.FAIL,
                provenance=Provenance.EXPLICIT_POLICY, semantic_state=SemanticState.MISCONFIGURED,
                observed=0, expected=1,
            ),
        ]
        scores = compute_scores(assessments)
        hw = scores.categories["hardware_vbs"]
        assert hw.pass_weight == 5
        assert hw.fail_weight == 5
        assert hw.compliance_pct == 50.0
        assert hw.coverage_pct == 100.0
