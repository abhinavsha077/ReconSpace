from __future__ import annotations

import hashlib
import time
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any

from .models import (
    AssessmentResult,
    AssessmentStatus,
    BenchmarkReport,
    RemediationAction,
    RemediationPlan,
)


def build_remediation_plan(
    report: BenchmarkReport,
    selected_assessment_ids: list[str] | None = None,
) -> RemediationPlan:
    """Generate a dry-run, read-only remediation plan for non-compliant assessments."""
    plan_id = f"plan_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    now = datetime.now(timezone.utc)
    expires_at = (now + timedelta(minutes=10)).isoformat()
    created_at = now.isoformat()

    actions: list[RemediationAction] = []
    restarts_needed: set[str] = set()
    elevation_needed = False
    all_rule_ids_in_plan: set[str] = set()
    conflicts: list[str] = []

    target_assessments: list[AssessmentResult] = []
    if selected_assessment_ids is not None:
        sel_set = set(selected_assessment_ids)
        target_assessments = [a for a in report.assessments if a.id in sel_set]
    else:
        target_assessments = [
            a for a in report.assessments if a.status in (AssessmentStatus.FAIL, AssessmentStatus.UNKNOWN)
        ]

    target_rule_ids = {a.rule_id for a in target_assessments if a.remediation}

    for item in target_assessments:
        if not item.remediation:
            continue

        rem = item.remediation
        action_id = f"act_{item.id.replace(':', '_')}"
        req_elev = rem.get("requires_elevation", False)
        if req_elev:
            elevation_needed = True

        restart_behavior = rem.get("restart", "none")
        if restart_behavior != "none":
            restarts_needed.add(restart_behavior)

        conflicts_with = rem.get("conflicts_with", [])
        for c in conflicts_with:
            if c in target_rule_ids and c != item.rule_id:
                conflicts.append(f"Conflict between {item.rule_id} and {c}")

        all_rule_ids_in_plan.add(item.rule_id)

        action = RemediationAction(
            action_id=action_id,
            rule_id=item.rule_id,
            title=item.title,
            mode=rem.get("mode", "manual"),
            risk=rem.get("risk", "low"),
            requires_elevation=req_elev,
            restart=restart_behavior,
            reversible=rem.get("reversible", True),
            impact=rem.get("impact", "Modifies system setting to conform with baseline."),
            current_value=item.observed,
            target_value=item.expected,
            powershell_script=rem.get("powershell_script", ""),
            reg_script=rem.get("reg_script", ""),
            manual_steps=rem.get("manual_steps", ""),
            conflicts_with=conflicts_with,
        )
        actions.append(action)

    # Compute plan hash
    hash_payload = f"{plan_id}:{report.report_id}:{len(actions)}:{','.join(sorted(all_rule_ids_in_plan))}"
    plan_hash = hashlib.sha256(hash_payload.encode("utf-8")).hexdigest()

    return RemediationPlan(
        plan_id=plan_id,
        plan_hash=plan_hash,
        report_id=report.report_id,
        created_at=created_at,
        expires_at=expires_at,
        actions=actions,
        total_actions=len(actions),
        requires_elevation=elevation_needed,
        restarts_required=sorted(list(restarts_needed)),
        conflicts_identified=conflicts,
    )
