import pytest

from reconspace.benchmark.catalog import (
    get_all_rules,
    get_catalog_hash,
    get_catalog_manifests,
    get_profile_manifest,
    get_rule,
    get_rules_for_profile,
)


class TestBenchmarkCatalog:
    def test_catalog_profiles_exist(self):
        manifests = get_catalog_manifests()
        assert len(manifests) >= 4
        pids = [m["profile_id"] for m in manifests]
        assert "cis-win11-v3-l1" in pids
        assert "ms-win11-24h2" in pids
        assert "disa-win11-essentials" in pids
        assert "recon-privacy-v1" in pids

    def test_all_profile_rules_exist_in_catalog(self):
        all_rules = get_all_rules()
        assert len(all_rules) >= 20

        manifests = get_catalog_manifests()
        for m in manifests:
            rule_ids = m.get("rule_ids", [])
            assert len(rule_ids) > 0
            for rid in rule_ids:
                assert rid in all_rules, f"Rule {rid} in profile {m['profile_id']} not found in catalog"

    def test_rule_schema_fields(self):
        all_rules = get_all_rules()
        valid_categories = {
            "hardware_vbs",
            "access_auth",
            "defender_asr",
            "network",
            "privacy_bloat",
        }
        for rid, rule in all_rules.items():
            assert rule["schema_version"] == "1.0.0"
            assert "id" in rule
            assert "title" in rule
            assert "description" in rule
            assert "rationale" in rule
            assert rule["category"] in valid_categories
            assert rule["dimension"] in ("security", "privacy", "informational")
            assert rule["severity"] in ("critical", "high", "medium", "low", "info")
            assert isinstance(rule["weight"], int)
            assert 0 <= rule["weight"] <= 10
            assert "probes" in rule and len(rule["probes"]) > 0
            assert "evaluation" in rule

    def test_catalog_hash_deterministic(self):
        h1 = get_catalog_hash()
        h2 = get_catalog_hash()
        assert h1 == h2
        assert len(h1) == 64

    def test_get_rules_for_profile(self):
        cis_rules = get_rules_for_profile("cis-win11-v3-l1")
        assert len(cis_rules) > 10
        r_ids = [r["id"] for r in cis_rules]
        assert "recon.secureboot.enabled" in r_ids
        assert "recon.uac.enablelua" in r_ids
        assert "recon.firewall.domain" in r_ids
