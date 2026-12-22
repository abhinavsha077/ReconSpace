from __future__ import annotations

import os
import tempfile
from reconspace.runner import (
    execute_action_pipeline,
    check_active_process_locks,
    is_system_protected_path,
    safe_recycle_path,
)


def test_system_protection_invariants():
    assert is_system_protected_path("C:\\")
    assert is_system_protected_path("C:\\Windows")
    assert is_system_protected_path("C:\\Program Files")
    assert is_system_protected_path("C:\\ProgramData\\Microsoft")
    assert not is_system_protected_path(os.path.join(os.environ["LOCALAPPDATA"], "D3DSCache"))
    # Another account's files are never ours to clean.
    assert is_system_protected_path("C:\\Users\\someone-else\\AppData\\Local\\D3DSCache")


def test_execute_action_pipeline_dry_run():
    # Create mock temporary directory with dummy files
    temp_dir = tempfile.mkdtemp()
    sub_file = os.path.join(temp_dir, "cache.tmp")
    with open(sub_file, "wb") as f:
        f.write(b"x" * 1024)

    try:
        events = []
        res = execute_action_pipeline(
            paths=[temp_dir],
            dry_run=True,
            confirm=False,
            progress_callback=lambda ev: events.append(ev),
        )
        assert res["success"]
        assert res["dry_run"]
        assert res["total_actions"] == 1
        assert res["actions"][0]["status"] == "SIMULATED_RECYCLE"
        assert len(events) == 1
        assert os.path.exists(temp_dir)
    finally:
        import shutil
        if os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)


def test_execute_action_pipeline_requires_confirmation_for_live():
    res = execute_action_pipeline(
        paths=["C:\\some\\nonexistent\\path"],
        dry_run=False,
        confirm=False,
    )
    assert res["success"]
    assert res["actions"][0]["status"] == "REJECTED_NO_CONFIRMATION"


def test_execute_action_pipeline_rejects_protected_path():
    res = execute_action_pipeline(
        paths=["C:\\Windows\\System32"],
        dry_run=True,
        confirm=True,
    )
    assert res["success"]
    assert res["actions"][0]["status"] == "REJECTED_PROTECTED_PATH"
