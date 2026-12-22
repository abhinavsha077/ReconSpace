from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from enum import Enum
from typing import Any


class AssessmentStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    REQUIRES_ELEVATION = "REQUIRES_ELEVATION"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNSUPPORTED = "UNSUPPORTED"
    UNKNOWN = "UNKNOWN"
    ERROR = "ERROR"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    NOT_IMPLEMENTED = "NOT_IMPLEMENTED"
    CANCELLED = "CANCELLED"


class Provenance(str, Enum):
    EXPLICIT_POLICY = "EXPLICIT_POLICY"
    OS_DEFAULT = "OS_DEFAULT"
    RUNTIME = "RUNTIME"
    MIXED = "MIXED"
    NONE = "NONE"


class SemanticState(str, Enum):
    EXPLICIT_POLICY = "EXPLICIT_POLICY"
    INHERENT_OS_DEFAULT = "INHERENT_OS_DEFAULT"
    MISCONFIGURED = "MISCONFIGURED"


class Category(str, Enum):
    HARDWARE_VBS = "hardware_vbs"
    ACCESS_AUTH = "access_auth"
    DEFENDER_ASR = "defender_asr"
    NETWORK = "network"
    PRIVACY_BLOAT = "privacy_bloat"


class Dimension(str, Enum):
    SECURITY = "security"
    PRIVACY = "privacy"
    INFORMATIONAL = "informational"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_WEIGHTS: dict[str, int] = {
    Severity.CRITICAL.value: 10,
    Severity.HIGH.value: 5,
    Severity.MEDIUM.value: 3,
    Severity.LOW.value: 1,
    Severity.INFO.value: 0,
}


@dataclass
class EvidenceItem:
    id: str
    collector_id: str
    target: str
    value: Any
    status: str  # observed, absent, denied, unsupported, error, timeout
    collected_at: str
    duration_ms: float = 0.0
    error_code: int | None = None
    details: str = ""
    privilege: str = "standard"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AssessmentResult:
    id: str
    rule_id: str
    control_id: str
    requirement_id: str
    profile_id: str
    title: str
    description: str
    category: str
    dimension: str
    severity: str
    weight: int
    status: AssessmentStatus
    provenance: Provenance
    semantic_state: SemanticState | None
    observed: Any
    expected: Any
    evidence_ids: list[str] = field(default_factory=list)
    reason_code: str = ""
    reason_text: str = ""
    remediation_eligible: bool = False
    remediation: dict[str, Any] | None = None
    references: list[dict[str, Any]] = field(default_factory=list)
    requires_elevation: bool = False
    timestamp: str = ""

    def to_dict(self) -> dict[str, Any]:
        res = asdict(self)
        res["status"] = self.status.value
        res["provenance"] = self.provenance.value
        res["semantic_state"] = self.semantic_state.value if self.semantic_state else None
        return res


@dataclass
class CategoryScore:
    category: str
    display_name: str
    pass_weight: int = 0
    fail_weight: int = 0
    unresolved_weight: int = 0
    evaluated_weight: int = 0
    compliance_pct: float | None = None
    coverage_pct: float | None = None
    pass_count: int = 0
    fail_count: int = 0
    requires_elevation_count: int = 0
    unresolved_count: int = 0
    not_applicable_count: int = 0
    total_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BenchmarkScore:
    compliance_pct: float | None
    coverage_pct: float | None
    grade: str
    provisional: bool
    pass_weight: int
    fail_weight: int
    unresolved_weight: int
    evaluated_weight: int
    total_applicable_weight: int
    categories: dict[str, CategoryScore] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)
    critical_gap_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        res = asdict(self)
        res["categories"] = {k: v.to_dict() for k, v in self.categories.items()}
        return res


@dataclass
class BenchmarkReport:
    schema_version: str
    engine_version: str
    catalog_hash: str
    scoring_version: str
    report_id: str
    scan_id: str
    created_at: str
    completed_at: str | None
    duration_ms: float
    mode: str  # effective | conformance
    status: str  # complete | partial | cancelled | failed
    context: dict[str, Any]
    profiles: list[str]
    scores: BenchmarkScore
    assessments: list[AssessmentResult] = field(default_factory=list)
    evidence: dict[str, EvidenceItem] = field(default_factory=dict)
    collector_diagnostics: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "engine_version": self.engine_version,
            "catalog_hash": self.catalog_hash,
            "scoring_version": self.scoring_version,
            "report_id": self.report_id,
            "scan_id": self.scan_id,
            "created_at": self.created_at,
            "completed_at": self.completed_at,
            "duration_ms": self.duration_ms,
            "mode": self.mode,
            "status": self.status,
            "context": self.context,
            "profiles": self.profiles,
            "scores": self.scores.to_dict(),
            "assessments": [a.to_dict() for a in self.assessments],
            "evidence": {k: v.to_dict() for k, v in self.evidence.items()},
            "collector_diagnostics": self.collector_diagnostics,
            "limitations": self.limitations,
        }


@dataclass
class RemediationAction:
    action_id: str
    rule_id: str
    title: str
    mode: str  # manual | copy_only | automated
    risk: str  # low | medium | high
    requires_elevation: bool
    restart: str  # none | app | sign_out | os
    reversible: bool
    impact: str
    current_value: Any
    target_value: Any
    powershell_script: str = ""
    reg_script: str = ""
    manual_steps: str = ""
    conflicts_with: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RemediationPlan:
    plan_id: str
    plan_hash: str
    report_id: str
    created_at: str
    expires_at: str
    actions: list[RemediationAction] = field(default_factory=list)
    total_actions: int = 0
    requires_elevation: bool = False
    restarts_required: list[str] = field(default_factory=list)
    conflicts_identified: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        res = asdict(self)
        res["actions"] = [a.to_dict() for a in self.actions]
        return res


def _known(cls: type, data: dict[str, Any]) -> dict[str, Any]:
    return {f.name: data[f.name] for f in fields(cls) if f.name in data}


def report_from_dict(data: dict[str, Any]) -> BenchmarkReport:
    """Rebuild a report from its own to_dict() output. Raw evidence is not restored."""
    raw_scores = data.get("scores") or {}
    scores = BenchmarkScore(**{
        "compliance_pct": None, "coverage_pct": None, "grade": "N/A", "provisional": False, "pass_weight": 0, "fail_weight": 0,
        "unresolved_weight": 0, "evaluated_weight": 0, "total_applicable_weight": 0, **_known(BenchmarkScore, raw_scores),
        "categories": {key: CategoryScore(**_known(CategoryScore, value)) for key, value in (raw_scores.get("categories") or {}).items()},
    })
    assessments = []
    for row in data.get("assessments") or []:
        values = _known(AssessmentResult, row)
        values["status"] = AssessmentStatus(values["status"])
        values["provenance"] = Provenance(values["provenance"])
        if values.get("semantic_state"):
            values["semantic_state"] = SemanticState(values["semantic_state"])
        assessments.append(AssessmentResult(**values))
    return BenchmarkReport(**{**_known(BenchmarkReport, data), "scores": scores, "assessments": assessments, "evidence": {}})
