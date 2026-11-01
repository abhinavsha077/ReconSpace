"""Unit and integration tests for Phase 4: CleanMyMac Maintenance & Speed."""

import json
from unittest.mock import patch, MagicMock
import pytest

from reconspace.maintenance import (
    get_ram_info,
    purge_standby_ram,
    flush_dns,
    get_all_maintenance_status,
    get_maintenance_recipes,
)
from reconspace.webapp import Handler


class TestMaintenanceUnit:
    def test_get_ram_info_schema(self):
        ram = get_ram_info()
        assert "supported" in ram
        assert "total_bytes" in ram
        assert "available_bytes" in ram
        assert "used_bytes" in ram
        assert "load_percent" in ram
        if ram["supported"]:
            assert ram["total_bytes"] > 0
            assert ram["available_bytes"] > 0
            assert 0 <= ram["load_percent"] <= 100

    def test_get_maintenance_recipes(self):
        recipes = get_maintenance_recipes()
        assert len(recipes) >= 2
        ids = [r["id"] for r in recipes]
        assert "sfc_scannow" in ids
        assert "dism_restorehealth" in ids
        for r in recipes:
            assert r["title"]
            assert r["command"]
            assert r["type"] == "cmd_admin"

    def test_get_all_maintenance_status(self):
        status = get_all_maintenance_status()
        assert "ram" in status
        assert "tasks" in status
        assert "recipes" in status
        task_ids = [t["id"] for t in status["tasks"]]
        assert "purge_ram" in task_ids
        assert "flush_dns" in task_ids
        assert "restart_search" in task_ids

    def test_flush_dns_execution(self):
        ok, msg = flush_dns()
        assert isinstance(ok, bool)
        assert isinstance(msg, str)
        assert len(msg) > 0

    def test_purge_standby_ram_execution(self):
        ok, freed_bytes, msg = purge_standby_ram()
        assert isinstance(ok, bool)
        assert isinstance(freed_bytes, int)
        assert freed_bytes >= 0
        assert isinstance(msg, str)


class TestMaintenanceAPI:
    def test_maintenance_status_requires_token(self):
        with patch.object(Handler, "_token_ok", return_value=False):
            with patch.object(Handler, "_send_json") as mock_send_json:
                h = Handler.__new__(Handler)
                h.path = "/api/maintenance/status"
                h.headers = {}
                h.do_GET()
                mock_send_json.assert_called_once_with({"error": "invalid local session token"}, 403)

    def test_maintenance_status_with_valid_token(self):
        with patch.object(Handler, "_token_ok", return_value=True):
            with patch.object(Handler, "_send_json") as mock_send_json:
                h = Handler.__new__(Handler)
                h.path = "/api/maintenance/status"
                h.headers = {}
                h.do_GET()
                mock_send_json.assert_called_once()
                args, _ = mock_send_json.call_args
                payload = args[0]
                assert payload["ok"] is True
                assert "status" in payload
                assert "ram" in payload["status"]

    def test_maintenance_run_purge_ram(self):
        with patch.object(Handler, "_token_ok", return_value=True):
            with patch.object(Handler, "_send_json") as mock_send_json:
                body_bytes = json.dumps({"task": "purge_ram"}).encode("utf-8")
                h = Handler.__new__(Handler)
                h.path = "/api/maintenance/run"
                h.headers = {"Content-Length": str(len(body_bytes))}
                h.rfile = MagicMock()
                h.rfile.read.return_value = body_bytes
                h.do_POST()
                mock_send_json.assert_called_once()
                args, _ = mock_send_json.call_args
                payload = args[0]
                assert payload["ok"] is True
                assert "freed_bytes" in payload
                assert "ram" in payload

    def test_maintenance_run_invalid_task_rejected(self):
        with patch.object(Handler, "_token_ok", return_value=True):
            with patch.object(Handler, "_send_json") as mock_send_json:
                body_bytes = json.dumps({"task": "invalid_task"}).encode("utf-8")
                h = Handler.__new__(Handler)
                h.path = "/api/maintenance/run"
                h.headers = {"Content-Length": str(len(body_bytes))}
                h.rfile = MagicMock()
                h.rfile.read.return_value = body_bytes
                h.do_POST()
                mock_send_json.assert_called_once()
                args, _ = mock_send_json.call_args
                payload = args[0]
                assert payload["ok"] is False
                assert "Unknown maintenance task" in payload["error"]
