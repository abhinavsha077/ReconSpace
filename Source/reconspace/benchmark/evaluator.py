from __future__ import annotations

from typing import Any

from .models import (
    AssessmentResult,
    AssessmentStatus,
    Provenance,
    SemanticState,
    EvidenceItem,
)


def resolve_field_value(field_path: str, context: dict[str, Any], evidence_map: dict[str, EvidenceItem]) -> tuple[bool, Any]:
    """Resolve a dot-separated field path against context or evidence items.

    Returns (found, value).
    """
    parts = field_path.split(".")
    root = parts[0]

    if root == "context":
        curr: Any = context
        for p in parts[1:]:
            if isinstance(curr, dict) and p in curr:
                curr = curr[p]
            else:
                return False, None
        return True, curr

    # Look in evidence map by probe_id
    probe_id = root
    if probe_id in evidence_map:
        ev = evidence_map[probe_id]
        if ev.status in ("absent", "denied", "error", "unsupported", "timeout"):
            return False, None

        if len(parts) == 1:
            return True, ev.value
        elif len(parts) == 2 and parts[1] == "value":
            return True, ev.value
        elif isinstance(ev.value, dict):
            curr = ev.value
            for p in parts[1:]:
                if isinstance(curr, dict) and p in curr:
                    curr = curr[p]
                else:
                    return False, None
            return True, curr

    return False, None


def evaluate_expression(
    expr: dict[str, Any],
    context: dict[str, Any],
    evidence_map: dict[str, EvidenceItem],
) -> bool | None:
    """Evaluate a boolean predicate with three-valued logic (True, False, None=Unknown)."""
    if "all" in expr:
        children = expr["all"]
        has_unknown = False
        for child in children:
            res = evaluate_expression(child, context, evidence_map)
            if res is False:
                return False
            if res is None:
                has_unknown = True
        return None if has_unknown else True

    if "any" in expr:
        children = expr["any"]
        has_unknown = False
        for child in children:
            res = evaluate_expression(child, context, evidence_map)
            if res is True:
                return True
            if res is None:
                has_unknown = True
        return None if has_unknown else False

    if "not" in expr:
        res = evaluate_expression(expr["not"], context, evidence_map)
        if res is None:
            return None
        return not res

    if "field" in expr and "op" in expr:
        field_path = expr["field"]
        op = expr["op"]
        expected = expr.get("value")

        found, actual = resolve_field_value(field_path, context, evidence_map)

        if op == "exists":
            return (actual is not None) if expected else (actual is None)

        if not found or actual is None:
            return None

        try:
            if op == "eq":
                return actual == expected
            elif op == "ne":
                return actual != expected
            elif op == "lt":
                return actual < expected
            elif op == "lte":
                return actual <= expected
            elif op == "gt":
                return actual > expected
            elif op == "gte":
                return actual >= expected
            elif op == "in":
                return actual in expected if isinstance(expected, (list, tuple, set, str)) else False
            elif op == "contains":
                if isinstance(actual, (list, tuple, set)):
                    return expected in actual
                elif isinstance(actual, str) and isinstance(expected, str):
                    return expected.lower() in actual.lower()
                return False
            elif op == "set_equals":
                return set(actual) == set(expected)
        except Exception:
            return None

    return None


def match_default_value(rule: dict[str, Any], context: dict[str, Any]) -> Any | None:
    """Find a verified OS default record matching current context."""
    defaults = rule.get("defaults", [])
    for d in defaults:
        when = d.get("when")
        if not when:
            continue
        # evaluate when against context alone
        if evaluate_expression(when, context, {}) is True:
            return d.get("value")
    return None


def evaluate_rule(
    rule: dict[str, Any],
    profile_id: str,
    context: dict[str, Any],
    evidence_map: dict[str, EvidenceItem],
    mode: str = "effective",  # "effective" or "conformance"
    is_elevated: bool = False,
) -> AssessmentResult:
    """Perform 3-state evaluation for a single benchmark rule."""
    rule_id = rule["id"]
    control_id = rule.get("control_id", rule_id)
    title = rule.get("title", rule_id)
    description = rule.get("description", "")
    category = rule.get("category", "access_auth")
    dimension = rule.get("dimension", "security")
    severity = rule.get("severity", "medium")
    weight = rule.get("weight", 3)
    requires_elevation = rule.get("requires_elevation", False)
    references = rule.get("references", [])
    remediation = rule.get("remediation")

    # Mapped requirement ID if available
    req_id = rule_id
    mappings = rule.get("mappings", [])
    mapping = next((m for m in mappings if m.get("profile_id") == profile_id), None)
    if mapping:
        req_id = mapping.get("requirement_id", rule_id)

    # 1. Applicability check
    applicability_expr = rule.get("applicability")
    if applicability_expr:
        app_res = evaluate_expression(applicability_expr, context, evidence_map)
        if app_res is False:
            return AssessmentResult(
                id=f"{profile_id}:{rule_id}",
                rule_id=rule_id,
                control_id=control_id,
                requirement_id=req_id,
                profile_id=profile_id,
                title=title,
                description=description,
                category=category,
                dimension=dimension,
                severity=severity,
                weight=weight,
                status=AssessmentStatus.NOT_APPLICABLE,
                provenance=Provenance.NONE,
                semantic_state=None,
                observed="N/A",
                expected="N/A",
                reason_code="NOT_APPLICABLE",
                reason_text="Control is not applicable to this operating system edition or architecture.",
                requires_elevation=requires_elevation,
            )

    # 2. Check probe evidence and elevation requirement
    probes = rule.get("probes", [])
    ev_ids = [p["id"] for p in probes if p["id"] in evidence_map]

    # Check if any probe had elevation denied or rule explicitly requires elevation
    if requires_elevation and not is_elevated:
        # Check if we have evidence regardless; if not, return neutral REQUIRES_ELEVATION
        any_observed = any(
            evidence_map[pid].status == "observed" for pid in ev_ids if pid in evidence_map
        )
        if not any_observed:
            return AssessmentResult(
                id=f"{profile_id}:{rule_id}",
                rule_id=rule_id,
                control_id=control_id,
                requirement_id=req_id,
                profile_id=profile_id,
                title=title,
                description=description,
                category=category,
                dimension=dimension,
                severity=severity,
                weight=weight,
                status=AssessmentStatus.REQUIRES_ELEVATION,
                provenance=Provenance.NONE,
                semantic_state=None,
                observed="Elevated permissions required",
                expected=str(rule.get("evaluation", {}).get("predicate", {}).get("value", "Configured")),
                evidence_ids=ev_ids,
                reason_code="REQUIRES_ELEVATION",
                reason_text="This inspection requires administrator privileges to inspect the target resource.",
                remediation_eligible=False,
                remediation=remediation,
                references=references,
                requires_elevation=True,
            )

    # Check for errors or denied reads among required probes
    any_error = False
    any_denied = False
    all_absent = True
    for p in probes:
        pid = p["id"]
        ev = evidence_map.get(pid)
        if not ev:
            continue
        if ev.status == "error":
            any_error = True
        elif ev.status == "denied":
            any_denied = True
        elif ev.status == "observed":
            all_absent = False

    if any_denied and not is_elevated:
        return AssessmentResult(
            id=f"{profile_id}:{rule_id}",
            rule_id=rule_id,
            control_id=control_id,
            requirement_id=req_id,
            profile_id=profile_id,
            title=title,
            description=description,
            category=category,
            dimension=dimension,
            severity=severity,
            weight=weight,
            status=AssessmentStatus.REQUIRES_ELEVATION,
            provenance=Provenance.NONE,
            semantic_state=None,
            observed="Access Denied",
            expected="Accessible",
            evidence_ids=ev_ids,
            reason_code="REQUIRES_ELEVATION",
            reason_text="Access to this registry key or WMI namespace was denied. Administrator check required.",
            requires_elevation=True,
        )

    if any_error:
        return AssessmentResult(
            id=f"{profile_id}:{rule_id}",
            rule_id=rule_id,
            control_id=control_id,
            requirement_id=req_id,
            profile_id=profile_id,
            title=title,
            description=description,
            category=category,
            dimension=dimension,
            severity=severity,
            weight=weight,
            status=AssessmentStatus.ERROR,
            provenance=Provenance.NONE,
            semantic_state=None,
            observed="Collector Error",
            expected="Valid observation",
            evidence_ids=ev_ids,
            reason_code="ERROR",
            reason_text="Underlying provider or collector failed during execution.",
            requires_elevation=requires_elevation,
        )

    # 3. Evaluate Predicate
    eval_config = rule.get("evaluation", {})
    predicate = eval_config.get("predicate", {})
    on_missing = eval_config.get("on_missing", "unknown")
    evidence_req = eval_config.get("evidence_requirement", "configuration")

    # Get observed summary from primary probe
    primary_probe = probes[0]["id"] if probes else ""
    observed_val = "Not configured"
    if primary_probe in evidence_map:
        pev = evidence_map[primary_probe]
        if pev.status == "observed":
            observed_val = pev.value

    expected_val = predicate.get("value")
    if expected_val is None and "field" in predicate:
        expected_val = "Conforming value"

    pred_res = evaluate_expression(predicate, context, evidence_map)

    # Case A: Explicit setting / probe observed and matches predicate
    if pred_res is True:
        prov = Provenance.RUNTIME if evidence_req == "runtime" else Provenance.EXPLICIT_POLICY
        sem = None if evidence_req == "runtime" else SemanticState.EXPLICIT_POLICY
        return AssessmentResult(
            id=f"{profile_id}:{rule_id}",
            rule_id=rule_id,
            control_id=control_id,
            requirement_id=req_id,
            profile_id=profile_id,
            title=title,
            description=description,
            category=category,
            dimension=dimension,
            severity=severity,
            weight=weight,
            status=AssessmentStatus.PASS,
            provenance=prov,
            semantic_state=sem,
            observed=observed_val,
            expected=expected_val,
            evidence_ids=ev_ids,
            reason_code="EXPLICIT_CONFORMING",
            reason_text="Configuration or runtime state explicitly satisfies the required benchmark baseline.",
            remediation_eligible=False,
            remediation=remediation,
            references=references,
            requires_elevation=requires_elevation,
        )

    # Case B: Explicit setting observed but MISCONFIGURED (fails predicate)
    if pred_res is False and not all_absent:
        return AssessmentResult(
            id=f"{profile_id}:{rule_id}",
            rule_id=rule_id,
            control_id=control_id,
            requirement_id=req_id,
            profile_id=profile_id,
            title=title,
            description=description,
            category=category,
            dimension=dimension,
            severity=severity,
            weight=weight,
            status=AssessmentStatus.FAIL,
            provenance=Provenance.EXPLICIT_POLICY if evidence_req != "runtime" else Provenance.RUNTIME,
            semantic_state=SemanticState.MISCONFIGURED,
            observed=observed_val,
            expected=expected_val,
            evidence_ids=ev_ids,
            reason_code="MISCONFIGURED",
            reason_text="Observed configuration or runtime state differs from the required benchmark value.",
            remediation_eligible=True,
            remediation=remediation,
            references=references,
            requires_elevation=requires_elevation,
        )

    # Case C: Setting is absent or unresolved
    if all_absent or pred_res is None:
        # Check if there is a verified Inherent OS Default
        matched_default = match_default_value(rule, context)
        if matched_default is not None:
            # Synthetic evaluation against default value
            dummy_ev = EvidenceItem(
                id=f"default_{primary_probe}",
                collector_id="catalog_default",
                target="inherent_default",
                value=matched_default,
                status="observed",
                collected_at="",
            )
            default_map = dict(evidence_map)
            default_map[primary_probe] = dummy_ev
            default_res = evaluate_expression(predicate, context, default_map)

            if default_res is True:
                # Effective protection mode passes via Inherent OS Default!
                if mode == "effective":
                    return AssessmentResult(
                        id=f"{profile_id}:{rule_id}",
                        rule_id=rule_id,
                        control_id=control_id,
                        requirement_id=req_id,
                        profile_id=profile_id,
                        title=title,
                        description=description,
                        category=category,
                        dimension=dimension,
                        severity=severity,
                        weight=weight,
                        status=AssessmentStatus.PASS,
                        provenance=Provenance.OS_DEFAULT,
                        semantic_state=SemanticState.INHERENT_OS_DEFAULT,
                        observed=f"Default ({matched_default})",
                        expected=expected_val,
                        evidence_ids=ev_ids,
                        reason_code="INHERENT_OS_DEFAULT",
                        reason_text="Explicit policy key absent, but the verified Windows 11 factory default meets the security requirement.",
                        remediation_eligible=False,
                        remediation=remediation,
                        references=references,
                        requires_elevation=requires_elevation,
                    )
                else:
                    # Conformance mode checks on_missing
                    if on_missing == "fail_explicit_requirement":
                        return AssessmentResult(
                            id=f"{profile_id}:{rule_id}",
                            rule_id=rule_id,
                            control_id=control_id,
                            requirement_id=req_id,
                            profile_id=profile_id,
                            title=title,
                            description=description,
                            category=category,
                            dimension=dimension,
                            severity=severity,
                            weight=weight,
                            status=AssessmentStatus.FAIL,
                            provenance=Provenance.OS_DEFAULT,
                            semantic_state=SemanticState.INHERENT_OS_DEFAULT,
                            observed="Absent (Default Conforms)",
                            expected="Explicit Policy Configuration Required",
                            evidence_ids=ev_ids,
                            reason_code="EXPLICIT_POLICY_REQUIRED",
                            reason_text="The benchmark standard requires explicit policy configuration; inherent OS default is not sufficient for formal conformance.",
                            remediation_eligible=True,
                            remediation=remediation,
                            references=references,
                            requires_elevation=requires_elevation,
                        )
                    else:
                        # Standard accepts OS default
                        return AssessmentResult(
                            id=f"{profile_id}:{rule_id}",
                            rule_id=rule_id,
                            control_id=control_id,
                            requirement_id=req_id,
                            profile_id=profile_id,
                            title=title,
                            description=description,
                            category=category,
                            dimension=dimension,
                            severity=severity,
                            weight=weight,
                            status=AssessmentStatus.PASS,
                            provenance=Provenance.OS_DEFAULT,
                            semantic_state=SemanticState.INHERENT_OS_DEFAULT,
                            observed=f"Default ({matched_default})",
                            expected=expected_val,
                            evidence_ids=ev_ids,
                            reason_code="INHERENT_OS_DEFAULT",
                            reason_text="Verified Windows default satisfies the baseline.",
                            remediation_eligible=False,
                            remediation=remediation,
                            references=references,
                            requires_elevation=requires_elevation,
                        )
            else:
                # Default is non-conforming
                return AssessmentResult(
                    id=f"{profile_id}:{rule_id}",
                    rule_id=rule_id,
                    control_id=control_id,
                    requirement_id=req_id,
                    profile_id=profile_id,
                    title=title,
                    description=description,
                    category=category,
                    dimension=dimension,
                    severity=severity,
                    weight=weight,
                    status=AssessmentStatus.FAIL,
                    provenance=Provenance.OS_DEFAULT,
                    semantic_state=SemanticState.MISCONFIGURED,
                    observed=f"Default ({matched_default})",
                    expected=expected_val,
                    evidence_ids=ev_ids,
                    reason_code="INHERENT_DEFAULT_INSECURE",
                    reason_text="Default OS posture is insecure or non-compliant.",
                    remediation_eligible=True,
                    remediation=remediation,
                    references=references,
                    requires_elevation=requires_elevation,
                )

        # No default record exists or fallback blocked
        if on_missing == "fail_explicit_requirement":
            return AssessmentResult(
                id=f"{profile_id}:{rule_id}",
                rule_id=rule_id,
                control_id=control_id,
                requirement_id=req_id,
                profile_id=profile_id,
                title=title,
                description=description,
                category=category,
                dimension=dimension,
                severity=severity,
                weight=weight,
                status=AssessmentStatus.FAIL,
                provenance=Provenance.NONE,
                semantic_state=SemanticState.MISCONFIGURED,
                observed="Setting Absent",
                expected="Explicit Policy Configuration Required",
                evidence_ids=ev_ids,
                reason_code="EXPLICIT_POLICY_REQUIRED",
                reason_text="Policy setting is absent from the system.",
                remediation_eligible=True,
                remediation=remediation,
                references=references,
                requires_elevation=requires_elevation,
            )

        return AssessmentResult(
            id=f"{profile_id}:{rule_id}",
            rule_id=rule_id,
            control_id=control_id,
            requirement_id=req_id,
            profile_id=profile_id,
            title=title,
            description=description,
            category=category,
            dimension=dimension,
            severity=severity,
            weight=weight,
            status=AssessmentStatus.UNKNOWN,
            provenance=Provenance.NONE,
            semantic_state=None,
            observed="Unknown / Absent",
            expected=expected_val,
            evidence_ids=ev_ids,
            reason_code="NO_EVIDENCE",
            reason_text="Setting is absent and no verified OS default record exists for this context.",
            remediation_eligible=True,
            remediation=remediation,
            references=references,
            requires_elevation=requires_elevation,
        )

    # Fallback to UNKNOWN
    return AssessmentResult(
        id=f"{profile_id}:{rule_id}",
        rule_id=rule_id,
        control_id=control_id,
        requirement_id=req_id,
        profile_id=profile_id,
        title=title,
        description=description,
        category=category,
        dimension=dimension,
        severity=severity,
        weight=weight,
        status=AssessmentStatus.UNKNOWN,
        provenance=Provenance.NONE,
        semantic_state=None,
        observed=observed_val,
        expected=expected_val,
        evidence_ids=ev_ids,
        reason_code="UNRESOLVED",
        reason_text="Evaluation could not determine a definitive pass or fail state.",
        remediation_eligible=False,
        remediation=remediation,
        references=references,
        requires_elevation=requires_elevation,
    )
