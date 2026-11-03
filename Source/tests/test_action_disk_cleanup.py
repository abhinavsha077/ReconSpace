import os
import pytest
from unittest.mock import patch, MagicMock

from reconspace.actions.disk_cleanup import (
    is_office_file_cache_protected,
    get_safe_disk_cleanup_targets,
    DiskCleanupEngine,
    execute_dism_cleanup,
    execute_cache_cleanup,
)
from reconspace.actions.base import ActionType, ActionStatus


def test_office_file_cache_strict_protection():
    # Crucial safety check: OfficeFileCache must be rejected unconditionally
    office_cache_sample = r"C:\Users\JohnDoe\AppData\Local\Microsoft\Office\16.0\OfficeFileCache\LocalCacheFile.dat"
    assert is_office_file_cache_protected(office_cache_sample) is True

    # Regular temp file should not be flagged as Office file cache
    normal_temp = r"C:\Users\JohnDoe\AppData\Local\Temp\junk.tmp"
    assert is_office_file_cache_protected(normal_temp) is False


def test_safe_disk_cleanup_plan_generation():
    items = DiskCleanupEngine.generate_plan()
    assert len(items) > 0

    ids = [it.id for it in items]
    assert "CLEANUP-DISM-COMPONENTSTORE" in ids
    assert "CLEANUP-DELIVERY-OPTIMIZATION" in ids
    assert "CLEANUP-CRASH-DUMPS" in ids
    assert "CLEANUP-BROWSER-SHADER-CACHES" in ids

    # Ensure no action touches OfficeFileCache
    for it in items:
        assert "OfficeFileCache" not in it.target


def test_dism_cleanup_execution_mock():
    with patch("reconspace.actions.disk_cleanup.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout="The operation completed successfully.")
        item = DiskCleanupEngine.generate_plan()[0]
        res = execute_dism_cleanup(item)
        assert res.status == ActionStatus.SUCCESS
        assert "successfully" in res.message


def test_dism_cleanup_timeout_handling():
    import subprocess
    with patch("reconspace.actions.disk_cleanup.subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="dism", timeout=1800)):
        item = DiskCleanupEngine.generate_plan()[0]
        res = execute_dism_cleanup(item)
        assert res.status == ActionStatus.FAILED
        assert "exceeded timeout" in res.message
