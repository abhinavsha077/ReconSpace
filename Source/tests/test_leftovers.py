from __future__ import annotations

import os
from reconspace.models import ApplicationRecord
from reconspace.ownership import find_orphaned_application_leftovers


def test_find_orphaned_application_leftovers_detects_uninstalled():
    apps = [
        ApplicationRecord(
            name="Google Chrome",
            version="120.0",
            publisher="Google LLC",
            estimated_size_bytes=500 * 1024 * 1024,
            install_location="C:\\Program Files\\Google\\Chrome",
            install_date=None,
            scope="machine",
            architecture="x64",
            classification="browser",
            note="",
            package_type="win32",
            is_framework=False,
        )
    ]
    # Simulate directory sizes with one matching app (Google) and one uninstalled app (OldVendor)
    dir_sizes = {
        "C:\\Users\\user\\AppData\\Local\\Google": 500 * 1024 * 1024,
        "C:\\Users\\user\\AppData\\Local\\OldVendorUninstalledApp": 150 * 1024 * 1024,
        "C:\\Users\\user\\AppData\\Local\\Temp": 50 * 1024 * 1024,
    }
    leftovers = find_orphaned_application_leftovers(
        applications=apps,
        directory_sizes=dir_sizes,
        scan_roots=["C:\\Users\\user\\AppData\\Local"],
    )
    leftover_paths = [item["path"] for item in leftovers]
    assert "C:\\Users\\user\\AppData\\Local\\OldVendorUninstalledApp" in leftover_paths
    assert "C:\\Users\\user\\AppData\\Local\\Google" not in leftover_paths
    assert "C:\\Users\\user\\AppData\\Local\\Temp" not in leftover_paths
