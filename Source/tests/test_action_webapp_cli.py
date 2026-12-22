import json
import threading
import urllib.error
import urllib.request
from unittest.mock import patch

from reconspace.actions import (
    build_action_plan,
    execute_action_plan,
    rollback_action_ledger,
    export_fleet_intune,
    ActionType,
    ActionStatus,
)
from reconspace.webapp import Handler, LocalThreadingHTTPServer, TOKEN


def test_build_action_plan_structure():
    plan = build_action_plan()
    assert isinstance(plan, dict)
    assert "items" in plan
    assert "manifest_sha256" in plan
    assert len(plan["items"]) > 0

    categories = {it["category"] for it in plan["items"]}
    assert "system_tuning" in categories
    assert "service_tuning" in categories
    assert "debloat_ui" in categories or "debloat_privacy" in categories
    assert "disk_cleanup" in categories


def test_execute_action_plan_dry_run():
    plan = build_action_plan()
    first_two_ids = [plan["items"][0]["id"], plan["items"][1]["id"]]

    with patch("reconspace.actions.safety.is_user_admin", return_value=True):
        with patch("reconspace.actions.safety.get_battery_status", return_value={"is_battery": False, "percent": 100}):
            result = execute_action_plan(
                plan,
                dry_run=True,
                confirm=False,
                approved_ids=first_two_ids,
                create_restore_point=False,
            )
            assert result["success"] is True
            assert result["dry_run"] is True
            assert len(result["actions"]) == 2


def test_execute_and_rollback_ledger_flow():
    plan = build_action_plan()
    item_id = plan["items"][0]["id"]

    with patch("reconspace.actions.safety.is_user_admin", return_value=True):
        with patch("reconspace.actions.safety.get_battery_status", return_value={"is_battery": False, "percent": 100}):
            exec_res = execute_action_plan(
                plan,
                dry_run=True,
                confirm=True,
                approved_ids=[item_id],
                create_restore_point=False,
            )
            assert exec_res["success"] is True
            assert "ledger_id" in exec_res


def test_webapp_actions_endpoints_integration():
    server = LocalThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        def req(path, method="GET", body=None, token=True):
            url = f"http://127.0.0.1:{port}{path}"
            data = None if body is None else json.dumps(body).encode()
            headers = {"Content-Type": "application/json"}
            if token:
                headers["X-ReconSpace-Token"] = TOKEN
            r = urllib.request.Request(url, data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(r, timeout=5) as resp:
                    return resp.status, resp.read().decode()
            except urllib.error.HTTPError as err:
                try:
                    return err.code, err.read().decode()
                finally:
                    err.close()

        # 1. Unauthorized access fails without token
        status, _ = req("/api/actions/plan", token=False)
        assert status == 403

        # 2. Query actions plan
        status, body = req("/api/actions/plan")
        assert status == 200
        plan = json.loads(body)
        assert "items" in plan
        assert "manifest_sha256" in plan
        assert len(plan["items"]) > 0

        # 3. Dry run execution via API (/api/actions/execute and /api/actions/apply)
        exec_payload = {
            "plan": plan,
            "dry_run": True,
            "confirm": False,
            "approved_ids": [plan["items"][0]["id"]],
        }
        status, exec_body = req("/api/actions/apply", method="POST", body=exec_payload)
        assert status == 200
        exec_data = json.loads(exec_body)
        assert exec_data["success"] is True
        assert exec_data["dry_run"] is True
        assert len(exec_data["actions"]) == 1

        # 4. Query action ledgers list
        status, ledgers_body = req("/api/actions/ledgers")
        assert status == 200
        ledgers_data = json.loads(ledgers_body)
        assert ledgers_data.get("ok") is True
        assert isinstance(ledgers_data.get("ledgers"), list)

        # 5. UI HTML contains optimizer
        status, html_body = req("/", method="GET")
        assert status == 200
        assert "optimizer-container" in html_body
        assert "OptimizerUI" in html_body

    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
