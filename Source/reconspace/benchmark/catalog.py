from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

_DATA_DIR = Path(__file__).resolve().parent / "data"

_MANIFESTS_CACHE: list[dict[str, Any]] | None = None
_RULES_CACHE: dict[str, dict[str, Any]] | None = None
_CATALOG_HASH_CACHE: str | None = None


def _load_manifests_file() -> list[dict[str, Any]]:
    path = _DATA_DIR / "manifests.json"
    if not path.is_file():
        return []
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data.get("profiles", [])


def _load_rules_file() -> dict[str, dict[str, Any]]:
    path = _DATA_DIR / "rules.json"
    if not path.is_file():
        return {}
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    rules_list = data.get("rules", [])
    return {r["id"]: r for r in rules_list if "id" in r}


def _calculate_catalog_hash() -> str:
    h = hashlib.sha256()
    for fname in ("manifests.json", "rules.json"):
        p = _DATA_DIR / fname
        if p.is_file():
            h.update(p.read_bytes())
    return h.hexdigest()


def get_catalog_manifests() -> list[dict[str, Any]]:
    global _MANIFESTS_CACHE
    if _MANIFESTS_CACHE is None:
        _MANIFESTS_CACHE = _load_manifests_file()
    return _MANIFESTS_CACHE


def get_profile_manifest(profile_id: str) -> dict[str, Any] | None:
    manifests = get_catalog_manifests()
    for m in manifests:
        if m.get("profile_id") == profile_id:
            return m
    return None


def get_all_rules() -> dict[str, dict[str, Any]]:
    global _RULES_CACHE
    if _RULES_CACHE is None:
        _RULES_CACHE = _load_rules_file()
    return _RULES_CACHE


def get_rule(rule_id: str) -> dict[str, Any] | None:
    return get_all_rules().get(rule_id)


def get_rules_for_profile(profile_id: str) -> list[dict[str, Any]]:
    manifest = get_profile_manifest(profile_id)
    if not manifest:
        return []
    rule_ids = manifest.get("rule_ids", [])
    all_rules = get_all_rules()
    return [all_rules[rid] for rid in rule_ids if rid in all_rules]


def get_catalog_hash() -> str:
    global _CATALOG_HASH_CACHE
    if _CATALOG_HASH_CACHE is None:
        _CATALOG_HASH_CACHE = _calculate_catalog_hash()
    return _CATALOG_HASH_CACHE


def reset_catalog_cache() -> None:
    global _MANIFESTS_CACHE, _RULES_CACHE, _CATALOG_HASH_CACHE
    _MANIFESTS_CACHE = None
    _RULES_CACHE = None
    _CATALOG_HASH_CACHE = None
