from __future__ import annotations

import ctypes
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class PreflightSafetyReport:
    passed: bool
    is_admin: bool
    battery_ok: bool
    restore_point_created: bool
    registry_backup_created: bool
    reason: str = ""
    details: dict[str, Any] = field(default_factory=dict)


def is_user_admin() -> bool:
    """Check if the current process has administrative elevation."""
    if os.name != "nt":
        return os.getuid() == 0 if hasattr(os, "getuid") else False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_battery_status() -> dict[str, Any]:
    """Check AC power and battery level via Win32 GetSystemPowerStatus."""
    if os.name != "nt":
        return {"is_battery": False, "percent": 100, "ac_line": True}

    class SYSTEM_POWER_STATUS(ctypes.Structure):
        _fields_ = [
            ("ACLineStatus", ctypes.c_byte),
            ("BatteryFlag", ctypes.c_byte),
            ("BatteryLifePercent", ctypes.c_byte),
            ("SystemStatusFlag", ctypes.c_byte),
            ("BatteryLifeTime", ctypes.c_ulong),
            ("BatteryFullLifeTime", ctypes.c_ulong),
        ]

    status = SYSTEM_POWER_STATUS()
    try:
        res = ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(status))
        if res:
            ac_online = status.ACLineStatus == 1
            percent = int(status.BatteryLifePercent)
            has_battery = status.BatteryFlag != 128 and status.BatteryFlag != 255
            return {
                "is_battery": has_battery and not ac_online,
                "percent": percent if percent <= 100 else 100,
                "ac_line": ac_online,
            }
    except Exception:
        pass
    return {"is_battery": False, "percent": 100, "ac_line": True}


def create_system_restore_point(description: str = "Before ReconSpace Optimization") -> tuple[bool, str]:
    """Attempt creating a Windows System Restore Point via PowerShell."""
    if os.name != "nt":
        return True, "Simulated restore point on non-Windows"

    ps_cmd = (
        f"try {{ "
        f"  Enable-ComputerRestore -Drive $env:SystemDrive -ErrorAction SilentlyContinue; "
        f"  Checkpoint-Computer -Description '{description}' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop; "
        f"  exit 0 "
        f"}} catch {{ exit 1 }}"
    )
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=90,
        )
        if res.returncode == 0:
            return True, "System Restore Point created successfully"
        return False, f"Checkpoint-Computer returned code {res.returncode}"
    except Exception as exc:
        return False, f"Failed to invoke Checkpoint-Computer: {exc}"


def export_fallback_registry_backup(output_dir: Path | str) -> tuple[bool, str]:
    """Fallback if restore point fails: exports HKLM and HKCU registry hives."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    hklm_path = out / "HKLM_backup.reg"
    hkcu_path = out / "HKCU_backup.reg"

    if os.name != "nt":
        return True, "Simulated registry export on non-Windows"

    try:
        res1 = subprocess.run(["reg.exe", "export", "HKLM", str(hklm_path), "/y"], capture_output=True, timeout=60)
        res2 = subprocess.run(["reg.exe", "export", "HKCU", str(hkcu_path), "/y"], capture_output=True, timeout=60)
        if res1.returncode == 0 and res2.returncode == 0:
            return True, f"Registry exported to {out}"
        return False, "reg export returned error"
    except Exception as exc:
        return False, f"reg export invocation error: {exc}"


def check_preflight_safety(
    require_admin: bool = True,
    create_restore_point: bool = False,
    backup_dir: Path | str | None = None,
) -> PreflightSafetyReport:
    """Evaluate pre-flight safety gates before applying optimization actions."""
    is_admin = is_user_admin()
    battery = get_battery_status()

    if require_admin and not is_admin:
        return PreflightSafetyReport(
            passed=False,
            is_admin=False,
            battery_ok=True,
            restore_point_created=False,
            registry_backup_created=False,
            reason="Administrator privileges are required to apply system actions.",
            details={"battery": battery},
        )

    # Battery guard: refuse if running on laptop battery below 20%
    if battery.get("is_battery") and battery.get("percent", 100) < 20:
        return PreflightSafetyReport(
            passed=False,
            is_admin=is_admin,
            battery_ok=False,
            restore_point_created=False,
            registry_backup_created=False,
            reason=f"Battery level too low ({battery.get('percent')}%) to safely modify system settings. Connect AC power.",
            details={"battery": battery},
        )

    rp_created = False
    reg_backup_created = False
    if create_restore_point:
        rp_ok, rp_msg = create_system_restore_point()
        rp_created = rp_ok
        if not rp_ok and backup_dir:
            reg_ok, _ = export_fallback_registry_backup(backup_dir)
            reg_backup_created = reg_ok

    return PreflightSafetyReport(
        passed=True,
        is_admin=is_admin,
        battery_ok=True,
        restore_point_created=rp_created,
        registry_backup_created=reg_backup_created,
        reason="Pre-flight safety checks passed.",
        details={"battery": battery},
    )
