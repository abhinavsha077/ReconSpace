from __future__ import annotations

import os
from reconspace.rules import BUILTIN_RULE_PACK
from reconspace.classify import CATEGORY_GROUPS, resolve_category_group


def test_builtin_rules_contain_directx_and_gpu_shaders():
    rule_ids = {r["id"] for r in BUILTIN_RULE_PACK.get("rules", [])}
    assert "directx-shader-cache" in rule_ids or any("shader" in rid for rid in rule_ids)


def test_builtin_rules_contain_ai_agent_caches():
    rule_ids = {r["id"] for r in BUILTIN_RULE_PACK.get("rules", [])}
    assert "ai-agent-cache" in rule_ids or any("ai" in rid for rid in rule_ids)


def test_builtin_rules_contain_rust_cargo_cache():
    rule_ids = {r["id"] for r in BUILTIN_RULE_PACK.get("rules", [])}
    assert "rust-cargo-build-cache" in rule_ids or any("rust" in rid for rid in rule_ids)


def test_resolve_category_group_handles_shaders_and_leftovers():
    assert resolve_category_group("DirectX shader cache") == "browser_app"
    assert resolve_category_group("NVIDIA DXCache") == "browser_app"
    assert resolve_category_group("Uninstalled App Leftovers") == "app_leftovers"
    assert resolve_category_group("Claude Code cache") == "ai_ml"
