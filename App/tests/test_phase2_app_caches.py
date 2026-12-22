"""Unit and integration tests for Phase 2: Application Caches & Visual Disk Tree."""

import os
import pytest

from reconspace.models import CollectorResult
from reconspace.windows_collectors import collect_application_caches
from reconspace.system_insights import build_system_findings
from reconspace.classify import resolve_category_group


class TestPhase2AppCaches:
    def test_collect_application_caches_structure(self):
        result = collect_application_caches()
        assert result.ok is True
        assert result.name == "application_caches"
        assert isinstance(result.data, list)
        for item in result.data:
            assert "app" in item
            assert "category" in item
            assert "name" in item
            assert "path" in item
            assert "size_bytes" in item
            assert "file_count" in item
            assert isinstance(item["size_bytes"], int)
            assert isinstance(item["file_count"], int)

    def test_category_group_resolution_for_app_caches(self):
        assert resolve_category_group("Application caches") == "browser_app"
        assert resolve_category_group("application cache") == "browser_app"

    def test_system_insights_generates_app_cache_findings(self, tmp_path):
        dummy_cache = tmp_path / "dummy_cache"
        dummy_cache.mkdir()
        dummy_file = dummy_cache / "cache_data.bin"
        dummy_file.write_bytes(b"A" * 2048)

        mock_data = [
            {
                "app": "TestBrowser",
                "category": "browser",
                "name": "TestBrowser HTTP Cache",
                "path": str(dummy_cache),
                "size_bytes": 2048,
                "file_count": 1,
            }
        ]

        collector = CollectorResult(name="application_caches", ok=True, data=mock_data)
        findings = build_system_findings([collector])

        cache_findings = [f for f in findings if f.category == "Application caches"]
        assert len(cache_findings) == 1
        f = cache_findings[0]
        assert f.disposition == "probably_safe_cleanup"
        assert f.risk == "low"
        assert f.confidence == "high"
        assert f.estimated_reclaimable_bytes == 2048
        assert f.path == str(dummy_cache)
        assert "TestBrowser" in f.related_to
        assert getattr(f, "tier", 1) == 1

    def test_space_lens_bundle_has_tree_and_breadcrumbs(self):
        space_lens_path = os.path.join(
            os.path.dirname(__file__), "..", "reconspace", "assets", "space-lens.js"
        )
        with open(space_lens_path, "r", encoding="utf-8") as f:
            content = f.read()

        assert "lens-tree-container" in content
        assert "lens-crumbs" in content
        assert "lens-meter-bar" in content
        assert "lensDrill" in content

    def test_care_flow_has_app_cache_handlers(self):
        care_flow_path = os.path.join(
            os.path.dirname(__file__), "..", "reconspace", "assets", "care-flow.js"
        )
        with open(care_flow_path, "r", encoding="utf-8") as f:
            content = f.read()

        assert "app_caches" in content
        assert "cleanAppCache" in content
