import pytest

from reconspace.benchmark.evaluator import (
    evaluate_expression,
    evaluate_rule,
    match_default_value,
    resolve_field_value,
)
from reconspace.benchmark.models import (
    AssessmentStatus,
    EvidenceItem,
    Provenance,
    SemanticState,
)


class TestBenchmarkEvaluator:
    def test_expression_evaluation_operators(self):
        context = {"os_family": "windows11", "build": 26100}
        ev_map = {
            "p1": EvidenceItem(id="p1", collector_id="test", target="tgt", value=1, status="observed", collected_at=""),
            "p2": EvidenceItem(id="p2", collector_id="test", target="tgt", value=["A", "B"], status="observed", collected_at=""),
        }

        # eq, ne, gt, in, contains, exists
        assert evaluate_expression({"field": "context.os_family", "op": "eq", "value": "windows11"}, context, ev_map) is True
        assert evaluate_expression({"field": "context.build", "op": "gte", "value": 22000}, context, ev_map) is True
        assert evaluate_expression({"field": "p1.value", "op": "eq", "value": 1}, context, ev_map) is True
        assert evaluate_expression({"field": "p2.value", "op": "contains", "value": "A"}, context, ev_map) is True
        assert evaluate_expression({"field": "p1.value", "op": "exists", "value": True}, context, ev_map) is True

    def test_expression_logic_combos(self):
        context = {}
        ev_map = {
            "p1": EvidenceItem(id="p1", collector_id="test", target="tgt", value=True, status="observed", collected_at=""),
            "p2": EvidenceItem(id="p2", collector_id="test", target="tgt", value=False, status="observed", collected_at=""),
        }
        # all
        assert evaluate_expression({"all": [{"field": "p1.value", "op": "eq", "value": True}, {"field": "p2.value", "op": "eq", "value": False}]}, context, ev_map) is True
        assert evaluate_expression({"all": [{"field": "p1.value", "op": "eq", "value": True}, {"field": "p2.value", "op": "eq", "value": True}]}, context, ev_map) is False

        # any
        assert evaluate_expression({"any": [{"field": "p1.value", "op": "eq", "value": True}, {"field": "p2.value", "op": "eq", "value": True}]}, context, ev_map) is True

        # not
        assert evaluate_expression({"not": {"field": "p1.value", "op": "eq", "value": False}}, context, ev_map) is True

    def test_rule_explicit_conforming_pass(self):
        rule = {
            "id": "test.rule.1",
            "title": "Test Conforming Setting",
            "category": "access_auth",
            "dimension": "security",
            "severity": "high",
            "weight": 5,
            "probes": [{"id": "probe1", "kind": "registry"}],
            "evaluation": {
                "predicate": {"field": "probe1.value", "op": "eq", "value": 1},
                "evidence_requirement": "configuration",
                "on_missing": "unknown",
            },
        }
        context = {"os_family": "windows11"}
        ev_map = {
            "probe1": EvidenceItem(id="probe1", collector_id="reg", target="k", value=1, status="observed", collected_at=""),
        }

        res = evaluate_rule(rule, "profile1", context, ev_map)
        assert res.status == AssessmentStatus.PASS
        assert res.provenance == Provenance.EXPLICIT_POLICY
        assert res.semantic_state == SemanticState.EXPLICIT_POLICY

    def test_rule_explicit_misconfigured_fail(self):
        rule = {
            "id": "test.rule.2",
            "title": "Test Insecure Explicit Setting",
            "category": "network",
            "severity": "critical",
            "weight": 10,
            "probes": [{"id": "probe1", "kind": "registry"}],
            "evaluation": {
                "predicate": {"field": "probe1.value", "op": "eq", "value": 0},
                "evidence_requirement": "configuration",
            },
        }
        context = {"os_family": "windows11"}
        ev_map = {
            "probe1": EvidenceItem(id="probe1", collector_id="reg", target="k", value=1, status="observed", collected_at=""),
        }

        res = evaluate_rule(rule, "profile1", context, ev_map)
        assert res.status == AssessmentStatus.FAIL
        assert res.semantic_state == SemanticState.MISCONFIGURED
        assert res.remediation_eligible is True

    def test_rule_3_state_inherent_os_default(self):
        rule = {
            "id": "test.smb1",
            "title": "SMBv1 Disabled",
            "category": "network",
            "severity": "critical",
            "weight": 10,
            "probes": [{"id": "probe_smb", "kind": "registry"}],
            "evaluation": {
                "predicate": {"field": "probe_smb.value", "op": "eq", "value": 4},
                "on_missing": "default_catalog",
            },
            "defaults": [
                {
                    "id": "def.smb1.win11",
                    "when": {"field": "context.os_family", "op": "eq", "value": "windows11"},
                    "value": 4,
                }
            ],
        }
        context = {"os_family": "windows11"}
        # Key is absent in registry
        ev_map = {
            "probe_smb": EvidenceItem(id="probe_smb", collector_id="reg", target="k", value=None, status="absent", collected_at=""),
        }

        # 1. Effective Protection mode: Inherent OS Default satisfies requirement!
        res_eff = evaluate_rule(rule, "profile1", context, ev_map, mode="effective")
        assert res_eff.status == AssessmentStatus.PASS
        assert res_eff.provenance == Provenance.OS_DEFAULT
        assert res_eff.semantic_state == SemanticState.INHERENT_OS_DEFAULT

        # 2. Benchmark Conformance mode with on_missing="fail_explicit_requirement"
        rule_strict = dict(rule)
        rule_strict["evaluation"] = dict(rule["evaluation"])
        rule_strict["evaluation"]["on_missing"] = "fail_explicit_requirement"
        res_conf = evaluate_rule(rule_strict, "profile1", context, ev_map, mode="conformance")
        assert res_conf.status == AssessmentStatus.FAIL
        assert res_conf.reason_code == "EXPLICIT_POLICY_REQUIRED"

    def test_rule_requires_elevation_neutral_handling(self):
        rule = {
            "id": "test.audit.pol",
            "title": "Audit Policy Inspection",
            "category": "access_auth",
            "requires_elevation": True,
            "weight": 5,
            "probes": [{"id": "audit_p", "kind": "command"}],
            "evaluation": {
                "predicate": {"field": "audit_p.Logon", "op": "contains", "value": "Success"},
            },
        }
        context = {"os_family": "windows11"}
        ev_map = {
            "audit_p": EvidenceItem(id="audit_p", collector_id="cmd", target="t", value=None, status="denied", collected_at=""),
        }

        res = evaluate_rule(rule, "profile1", context, ev_map, is_elevated=False)
        assert res.status == AssessmentStatus.REQUIRES_ELEVATION
        assert res.reason_code == "REQUIRES_ELEVATION"

    def test_rule_not_applicable(self):
        rule = {
            "id": "test.win11.only",
            "title": "Windows 11 Only Feature",
            "applicability": {"field": "context.os_family", "op": "eq", "value": "windows11"},
            "probes": [{"id": "p", "kind": "registry"}],
            "evaluation": {"predicate": {"field": "p.value", "op": "eq", "value": 1}},
        }
        context = {"os_family": "windows10"}
        ev_map = {}

        res = evaluate_rule(rule, "profile1", context, ev_map)
        assert res.status == AssessmentStatus.NOT_APPLICABLE
