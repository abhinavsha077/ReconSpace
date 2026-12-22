import pytest
from unittest.mock import patch, MagicMock

from reconspace.actions.system_tuning import (
    compute_svchost_split_kb,
    compute_pagefile_target,
    compute_hibernation_policy,
    HardwareProfile,
    SystemTuningEngine,
)
from reconspace.actions.safety import (
    check_preflight_safety,
    PreflightSafetyReport,
)


def test_svchost_split_kb_formula():
    # Below 4GB RAM threshold: returns default 380000 KB (Windows fallback)
    assert compute_svchost_split_kb(ram_bytes=2 * 1024**3) == 380000
    # 8GB RAM: sets exactly to 8GB in KB
    assert compute_svchost_split_kb(ram_bytes=8 * 1024**3) == 8 * 1024 * 1024
    # 32GB RAM: sets to 32GB in KB
    assert compute_svchost_split_kb(ram_bytes=32 * 1024**3) == 32 * 1024 * 1024


def test_pagefile_target_formula():
    # >= 32GB RAM -> system-managed '?:\pagefile.sys'
    target_32gb = compute_pagefile_target(ram_bytes=32 * 1024**3, system_drive="C:")
    assert target_32gb == "?:\\pagefile.sys"

    # 16GB RAM -> fixed 4096 min, 24576 max
    target_16gb = compute_pagefile_target(ram_bytes=16 * 1024**3, system_drive="C:")
    assert target_16gb == "C:\\pagefile.sys 4096 24576"

    # 8GB RAM -> fixed 4096 min, 16384 max
    target_8gb = compute_pagefile_target(ram_bytes=8 * 1024**3, system_drive="C:")
    assert target_8gb == "C:\\pagefile.sys 4096 16384"

    # 4GB RAM -> fixed 4096 min, 8192 max
    target_4gb = compute_pagefile_target(ram_bytes=4 * 1024**3, system_drive="C:")
    assert target_4gb == "C:\\pagefile.sys 4096 8192"


def test_hibernation_policy_decision():
    # Desktop chassis (ChassisType 3 = Desktop) -> disable hibernation to save RAM GB
    profile_desktop = HardwareProfile(
        ram_bytes=32 * 1024**3,
        is_ssd=True,
        is_laptop=False,
        chassis_types=[3],
    )
    assert compute_hibernation_policy(profile_desktop) == "DISABLE"

    # Laptop chassis (ChassisType 9 = Laptop / 10 = Notebook) -> keep hibernation on or reduced
    profile_laptop = HardwareProfile(
        ram_bytes=16 * 1024**3,
        is_ssd=True,
        is_laptop=True,
        chassis_types=[10],
    )
    assert compute_hibernation_policy(profile_laptop) == "KEEP_OR_REDUCED"


def test_preflight_safety_report():
    with patch("reconspace.actions.safety.is_user_admin", return_value=True):
        with patch("reconspace.actions.safety.get_battery_status", return_value={"is_battery": False, "percent": 100}):
            report = check_preflight_safety()
            assert isinstance(report, PreflightSafetyReport)
            assert report.is_admin is True
            assert report.passed is True

    # When not admin, safety check fails
    with patch("reconspace.actions.safety.is_user_admin", return_value=False):
        report_no_admin = check_preflight_safety()
        assert report_no_admin.is_admin is False
        assert report_no_admin.passed is False
        assert "Administrator" in report_no_admin.reason
