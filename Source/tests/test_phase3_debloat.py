"""Unit and integration tests for Phase 3: ReviOS / WinUtil Debloat Hub."""

import json
import os
import tempfile
from unittest.mock import patch
import pytest

from reconspace.debloat import (
    DEBLOAT_TWEAKS,
    list_all_tweaks,
    get_tweak_status,
    generate_powershell_recipe,
    create_registry_backup,
    apply_debloat_tweak,
)
from reconspace.webapp import Handler, STATE


class TestDebloatUnit:
    def test_debloat_definitions_valid(self):
        assert len(DEBLOAT_TWEAKS) >= 4
        ids = [t["id"] for t in DEBLOAT_TWEAKS]
        assert "bing_search" in ids
        assert "telemetry" in ids
        assert "lockscreen_ads" in ids
        assert "edge_preload" in ids

        for t in DEBLOAT_TWEAKS:
            assert t["id"]
            assert t["title"]
            assert t["description"]
            assert t["category"] in {"privacy", "ads", "performance"}
            assert len(t["keys"]) > 0
            for k in t["keys"]:
                assert k["hive"] in {"HKCU", "HKLM"}
                assert k["path"]
                assert k["name"]
                assert "stripped_value" in k
                assert "default_value" in k

    def test_list_all_tweaks_returns_complete_status(self):
        tweaks = list_all_tweaks()
        assert len(tweaks) == len(DEBLOAT_TWEAKS)
        for tw in tweaks:
            assert "id" in tw
            assert "title" in tw
            assert "description" in tw
            assert "category" in tw
            assert "active" in tw
            assert "supported" in tw
            assert isinstance(tw["active"], bool)

    def test_get_tweak_status_known_and_unknown(self):
        status = get_tweak_status("bing_search")
        assert status is not None
        assert status["id"] == "bing_search"
        assert "keys_status" in status

        unknown = get_tweak_status("non_existent_tweak")
        assert unknown is None

    def test_generate_powershell_recipe(self):
        recipe_enable = generate_powershell_recipe("bing_search", True)
        assert "DisableSearchBoxSuggestions" in recipe_enable
        assert "BingSearchEnabled" in recipe_enable
        assert "Set-ItemProperty" in recipe_enable
        assert "Value 1" in recipe_enable or "Value 0" in recipe_enable

        recipe_disable = generate_powershell_recipe("bing_search", False)
        assert "Set-ItemProperty" in recipe_disable

        recipe_unknown = generate_powershell_recipe("invalid", True)
        assert recipe_unknown == ""

    def test_create_registry_backup_format(self, tmp_path):
        tweak = DEBLOAT_TWEAKS[0]
        backup_file = create_registry_backup(tweak, backup_dir=str(tmp_path))
        assert os.path.isfile(backup_file)
        with open(backup_file, "r", encoding="utf-8") as f:
            content = f.read()
        assert "Windows Registry Editor Version 5.00" in content
        assert "HKEY_CURRENT_USER" in content or "HKEY_LOCAL_MACHINE" in content

    def test_apply_debloat_tweak_unknown_id(self):
        ok, msg = apply_debloat_tweak("fake_tweak_id", True)
        assert ok is False
        assert "Unknown tweak" in msg


class TestDebloatAPI:
    def test_debloat_list_requires_token(self):
        with patch.object(Handler, "_token_ok", return_value=False):
            with patch.object(Handler, "_send_json") as mock_send_json:
                h = Handler.__new__(Handler)
                h.path = "/api/debloat/list"
                h.headers = {}
                h.do_GET()
                mock_send_json.assert_called_once_with({"error": "invalid local session token"}, 403)

    def test_debloat_list_with_valid_token(self):
        with patch.object(Handler, "_token_ok", return_value=True):
            with patch.object(Handler, "_send_json") as mock_send_json:
                h = Handler.__new__(Handler)
                h.path = "/api/debloat/list"
                h.headers = {}
                h.do_GET()
                mock_send_json.assert_called_once()
                args, _ = mock_send_json.call_args
                payload = args[0]
                assert payload["ok"] is True
                assert "tweaks" in payload
                assert len(payload["tweaks"]) >= 4
