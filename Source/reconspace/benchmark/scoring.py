from __future__ import annotations

from typing import Iterable

from .models import (
    AssessmentResult,
    AssessmentStatus,
    BenchmarkScore,
    Category,
    CategoryScore,
    Severity,
)

CATEGORY_DISPLAY_NAMES: dict[str, str] = {
    Category.HARDWARE_VBS.value: "Hardware / VBS",
    Category.ACCESS_AUTH.value: "Access & Auth",
    Category.DEFENDER_ASR.value: "Defender & ASR",
    Category.NETWORK.value: "Network",
    Category.PRIVACY_BLOAT.value: "Privacy & Bloat",
}


def compute_grade(compliance_pct: float | None, coverage_pct: float | None) -> tuple[str, bool]:
    """Compute the letter grade and provisional flag according to PRD §8.2.

    Returns (grade, is_provisional).
    """
    if compliance_pct is None or coverage_pct is None or coverage_pct < 50.0:
        return "Insufficient Coverage", False

    is_provisional = coverage_pct < 90.0

    if compliance_pct >= 98.0:
        return "A+", is_provisional
    elif compliance_pct >= 90.0:
        return "A", is_provisional
    elif compliance_pct >= 80.0:
        return "B", is_provisional
    elif compliance_pct >= 65.0:
        return "C", is_provisional
    else:
        return "F", is_provisional


def compute_scores(assessments: Iterable[AssessmentResult]) -> BenchmarkScore:
    """Compute overall and category-level weighted compliance, coverage, and posture grades."""
    p_weight = 0
    f_weight = 0
    u_weight = 0

    counts: dict[str, int] = {
        "pass": 0,
        "fail": 0,
        "requires_elevation": 0,
        "unknown": 0,
        "error": 0,
        "not_applicable": 0,
        "unresolved": 0,
        "total": 0,
    }
    critical_gaps = 0

    # Initialize categories
    cat_scores: dict[str, CategoryScore] = {}
    for cat_enum in Category:
        cval = cat_enum.value
        cat_scores[cval] = CategoryScore(
            category=cval,
            display_name=CATEGORY_DISPLAY_NAMES.get(cval, cval),
        )

    for item in assessments:
        counts["total"] += 1
        cat = item.category
        if cat not in cat_scores:
            cat_scores[cat] = CategoryScore(
                category=cat,
                display_name=CATEGORY_DISPLAY_NAMES.get(cat, cat.replace("_", " ").title()),
            )
        cs = cat_scores[cat]
        cs.total_count += 1

        w = item.weight

        if item.status == AssessmentStatus.NOT_APPLICABLE:
            counts["not_applicable"] += 1
            cs.not_applicable_count += 1
            continue

        if item.status == AssessmentStatus.PASS:
            p_weight += w
            cs.pass_weight += w
            counts["pass"] += 1
            cs.pass_count += 1

        elif item.status == AssessmentStatus.FAIL:
            f_weight += w
            cs.fail_weight += w
            counts["fail"] += 1
            cs.fail_count += 1
            if item.severity == Severity.CRITICAL.value:
                critical_gaps += 1

        else:
            # Unresolved status: REQUIRES_ELEVATION, UNKNOWN, ERROR, UNSUPPORTED, etc.
            u_weight += w
            cs.unresolved_weight += w
            counts["unresolved"] += 1
            cs.unresolved_count += 1

            if item.status == AssessmentStatus.REQUIRES_ELEVATION:
                counts["requires_elevation"] += 1
                cs.requires_elevation_count += 1
            elif item.status == AssessmentStatus.ERROR:
                counts["error"] += 1
            elif item.status == AssessmentStatus.UNKNOWN:
                counts["unknown"] += 1

    # Overall calculation
    evaluated_weight = p_weight + f_weight
    total_applicable_weight = evaluated_weight + u_weight

    compliance_pct: float | None = None
    if evaluated_weight > 0:
        compliance_pct = round(100.0 * p_weight / evaluated_weight, 1)

    coverage_pct: float | None = None
    if total_applicable_weight > 0:
        coverage_pct = round(100.0 * evaluated_weight / total_applicable_weight, 1)

    grade, provisional = compute_grade(compliance_pct, coverage_pct)

    # Category-level calculation
    for cs in cat_scores.values():
        c_eval = cs.pass_weight + cs.fail_weight
        cs.evaluated_weight = c_eval
        c_tot = c_eval + cs.unresolved_weight
        if c_eval > 0:
            cs.compliance_pct = round(100.0 * cs.pass_weight / c_eval, 1)
        if c_tot > 0:
            cs.coverage_pct = round(100.0 * c_eval / c_tot, 1)

    return BenchmarkScore(
        compliance_pct=compliance_pct,
        coverage_pct=coverage_pct,
        grade=grade,
        provisional=provisional,
        pass_weight=p_weight,
        fail_weight=f_weight,
        unresolved_weight=u_weight,
        evaluated_weight=evaluated_weight,
        total_applicable_weight=total_applicable_weight,
        categories=cat_scores,
        counts=counts,
        critical_gap_count=critical_gaps,
    )
