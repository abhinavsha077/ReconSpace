from __future__ import annotations

import os
from reconspace.maintenance import (
    get_all_maintenance_status,
    run_maintenance_task,
    flush_dns,
    restart_explorer_shell,
)


def test_maintenance_status_catalog():
    status = get_all_maintenance_status()
    assert "ram" in status
    assert "tasks" in status
    assert "recipes" in status
    task_ids = {t["id"] for t in status["tasks"]}
    assert "purge_ram" in task_ids
    assert "flush_dns" in task_ids
    assert "restart_explorer" in task_ids


def test_run_maintenance_task_dispatch():
    ok, msg = run_maintenance_task("invalid_task_id")
    assert not ok
    assert "Unknown maintenance task" in msg


def test_run_maintenance_task_flush_dns():
    ok, msg = run_maintenance_task("flush_dns")
    assert isinstance(ok, bool)
    assert isinstance(msg, str)
