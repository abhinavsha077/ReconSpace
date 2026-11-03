from __future__ import annotations

import ctypes
import os
import subprocess
import time
import winreg
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .base import ActionPlanItem, ActionResult, ActionStatus, ActionType
from .ledger import ReversibleLedger


@dataclass
class HardwareProfile:
    ram_bytes: int
    is_ssd: bool
    is_laptop: bool
    chassis_types: list[int] = field(default_factory=list)
    system_drive: str = "C:"


def get_installed_ram_bytes() -> int:
    """Retrieve installed physical RAM in bytes."""
    if os.name != "nt":
        return 16 * 1024**3
    try:
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]
        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            return int(stat.ullTotalPhys)
    except Exception:
        pass
    return 16 * 1024**3


def detect_hardware_profile() -> HardwareProfile:
    ram = get_installed_ram_bytes()
    sys_drive = os.environ.get("SystemDrive", "C:")

    chassis_types = [3]  # default desktop
    is_laptop = False

    # Attempt chassis detection via PowerShell CIM
    try:
        cmd = "Get-CimInstance Win32_SystemEnclosure | Select-Object -ExpandProperty ChassisTypes"
        res = subprocess.run(
            ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", cmd],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode == 0 and res.stdout.strip():
            raw_types = [int(x.strip()) for x in res.stdout.strip().split() if x.strip().isdigit()]
            if raw_types:
                chassis_types = raw_types
                laptop_types = {8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32}
                is_laptop = any(t in laptop_types for t in chassis_types)
    except Exception:
        pass

    # SSD detection: check seek penalty or BusType
    is_ssd = True
    try:
        cmd = f"(Get-Partition -DriveLetter '{sys_drive.strip(':')}' | Get-Disk).MediaType"
        res = subprocess.run(
            ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", cmd],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode == 0:
            out = res.stdout.strip()
            if "HDD" in out:
                is_ssd = False
    except Exception:
        pass

    return HardwareProfile(
        ram_bytes=ram,
        is_ssd=is_ssd,
        is_laptop=is_laptop,
        chassis_types=chassis_types,
        system_drive=sys_drive,
    )


def compute_svchost_split_kb(ram_bytes: int) -> int:
    """Set SvcHost split threshold to physical RAM if >= 4GB; otherwise default."""
    if ram_bytes < 4 * 1024**3:
        return 380000  # 380 MB Windows fallback for low memory
    return ram_bytes // 1024


def compute_pagefile_target(ram_bytes: int, system_drive: str = "C:") -> str:
    """Calculate target PagingFiles value based on installed RAM."""
    ram_mb = ram_bytes // (1024 * 1024)
    if ram_mb >= 32768:
        return "?:\\pagefile.sys"
    if ram_mb < 8192:
        max_mb = 8192
    elif ram_mb < 16384:
        max_mb = 16384
    else:
        max_mb = 24576
    return f"{system_drive}\\pagefile.sys 4096 {max_mb}"


def compute_hibernation_policy(profile: HardwareProfile) -> str:
    """Desktops disable hibernation; laptops keep enabled for battery safety."""
    if profile.is_laptop:
        return "KEEP_OR_REDUCED"
    return "DISABLE"


class SystemTuningEngine:
    @staticmethod
    def generate_plan(profile: HardwareProfile | None = None) -> list[ActionPlanItem]:
        prof = profile or detect_hardware_profile()
        items: list[ActionPlanItem] = []

        # 1. SvcHost Split Threshold
        svchost_kb = compute_svchost_split_kb(prof.ram_bytes)
        items.append(ActionPlanItem(
            id="TUNE-SVCHOST",
            action_type=ActionType.REGISTRY_SET,
            category="system_tuning",
            title="Configure SvcHost Split Threshold",
            description=f"Set SvcHostSplitThresholdInKB to {svchost_kb} KB to isolate service crashes.",
            target=r"HKLM\SYSTEM\CurrentControlSet\Control\SvcHostSplitThresholdInKB",
            desired_state={"value": svchost_kb, "type": "REG_DWORD"},
            estimated_benefit="Prevents grouped service crash cascading; improves system stability.",
            requires_elevation=True,
        ))

        # 2. Pagefile Sizing
        pf_target = compute_pagefile_target(prof.ram_bytes, prof.system_drive)
        items.append(ActionPlanItem(
            id="TUNE-PAGEFILE",
            action_type=ActionType.REGISTRY_SET,
            category="system_tuning",
            title="Configure Memory Management Pagefile",
            description=f"Set PagingFiles to '{pf_target}' directly in registry to bypass WMI bugs.",
            target=r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PagingFiles",
            desired_state={"value": [pf_target], "type": "REG_MULTI_SZ"},
            estimated_benefit="Eliminates pagefile expansion latency during heavy workloads.",
            requires_elevation=True,
        ))

        # 3. Hibernation & Fast Startup
        hib_action = compute_hibernation_policy(prof)
        if hib_action == "DISABLE":
            items.append(ActionPlanItem(
                id="TUNE-HIBERNATE",
                action_type=ActionType.POWER_HIBERNATION,
                category="system_tuning",
                title="Disable Desktop Hibernation (Reclaim RAM-size disk space)",
                description="Disables hiberfil.sys on desktop chassis, freeing 16-64 GB and preventing Fast Startup driver lockups.",
                target="powercfg -h off",
                desired_state={"enabled": False},
                estimated_benefit=f"Reclaims {prof.ram_bytes // (1024**3)} GB storage and prevents shutdown sleep corruption.",
                requires_elevation=True,
            ))

        # 4. Network Throttling Index & System Responsiveness
        items.append(ActionPlanItem(
            id="TUNE-NET-THROTTLE",
            action_type=ActionType.REGISTRY_SET,
            category="latency_tuning",
            title="Disable Network Throttling for Low-Latency Gaming/Audio",
            description="Sets NetworkThrottlingIndex to 0xffffffff in Multimedia SystemProfile.",
            target=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\NetworkThrottlingIndex",
            desired_state={"value": 0xffffffff, "type": "REG_DWORD"},
            estimated_benefit="Removes 10-packet-per-millisecond packet throttling under load.",
            requires_elevation=True,
        ))

        items.append(ActionPlanItem(
            id="TUNE-SYS-RESPONSIVE",
            action_type=ActionType.REGISTRY_SET,
            category="latency_tuning",
            title="Tune System Responsiveness (90% foreground priority)",
            description="Sets SystemResponsiveness to 10 in Multimedia SystemProfile.",
            target=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\SystemResponsiveness",
            desired_state={"value": 10, "type": "REG_DWORD"},
            estimated_benefit="Prioritizes foreground application CPU responsiveness.",
            requires_elevation=True,
        ))

        # 5. Long File Paths Support
        items.append(ActionPlanItem(
            id="TUNE-LONG-PATHS",
            action_type=ActionType.REGISTRY_SET,
            category="system_tuning",
            title="Enable NTFS Long File Paths (>260 chars)",
            description="Sets LongPathsEnabled to 1 in FileSystem.",
            target=r"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\LongPathsEnabled",
            desired_state={"value": 1, "type": "REG_DWORD"},
            estimated_benefit="Eliminates MAX_PATH limitations for deep directory developer trees.",
            requires_elevation=True,
        ))

        # 6. Service Shutdown Timeout
        items.append(ActionPlanItem(
            id="TUNE-SHUTDOWN-TIMEOUT",
            action_type=ActionType.REGISTRY_SET,
            category="system_tuning",
            title="Set Service Shutdown Timeout to 5 Seconds",
            description="Sets WaitToKillServiceTimeout to '5000' preventing hung shutdowns.",
            target=r"HKLM\SYSTEM\CurrentControlSet\Control\WaitToKillServiceTimeout",
            desired_state={"value": "5000", "type": "REG_SZ"},
            estimated_benefit="Reduces system shutdown delays from 20s+ to 5s.",
            requires_elevation=True,
        ))

        # 7. Hardware Accelerated GPU Scheduling (HAGS)
        items.append(ActionPlanItem(
            id="TUNE-HAGS",
            action_type=ActionType.REGISTRY_SET,
            category="gaming_tuning",
            title="Enable Hardware-Accelerated GPU Scheduling (HAGS)",
            description="Sets HwSchMode to 2 under GraphicsDrivers.",
            target=r"HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\HwSchMode",
            desired_state={"value": 2, "type": "REG_DWORD"},
            estimated_benefit="Reduces input latency and CPU draw call scheduling overhead.",
            requires_elevation=True,
        ))

        return items


def execute_registry_action(item: ActionPlanItem, dry_run: bool = False) -> ActionResult:
    """Apply a REGISTRY_SET action and read its previous state."""
    target = item.target
    desired = item.desired_state
    val_name = os.path.basename(target)
    key_path = os.path.dirname(target)

    if os.name != "nt":
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.SUCCESS,
            target=target,
            previous_state={"value": 0, "type": desired.get("type", "REG_DWORD")},
            applied_state=desired,
            message="Simulated registry action on non-Windows",
            timestamp=time.time(),
        )

    # Resolve root key
    root_map = {
        "HKLM": winreg.HKEY_LOCAL_MACHINE,
        "HKCU": winreg.HKEY_CURRENT_USER,
        "HKU": winreg.HKEY_USERS,
    }
    parts = key_path.split("\\", 1)
    root_str = parts[0]
    sub_key = parts[1] if len(parts) > 1 else ""
    root = root_map.get(root_str, winreg.HKEY_LOCAL_MACHINE)

    # Read current state
    prev_state = {}
    try:
        with winreg.OpenKey(root, sub_key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as hkey:
            curr_val, curr_type = winreg.QueryValueEx(hkey, val_name)
            type_str = "REG_DWORD" if curr_type == winreg.REG_DWORD else "REG_SZ" if curr_type == winreg.REG_SZ else "REG_MULTI_SZ"
            prev_state = {"value": curr_val, "type": type_str}
            if curr_val == desired.get("value"):
                return ActionResult(
                    item_id=item.id,
                    status=ActionStatus.SKIPPED_ALREADY_CONFIGURED,
                    target=target,
                    previous_state=prev_state,
                    applied_state=desired,
                    message="Registry value is already in desired state.",
                    timestamp=time.time(),
                )
    except FileNotFoundError:
        prev_state = {"_DID_NOT_EXIST": True}
    except Exception as exc:
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.FAILED,
            target=target,
            message=f"Failed to query registry: {exc}",
            timestamp=time.time(),
        )

    if dry_run:
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.SUCCESS,
            target=target,
            previous_state=prev_state,
            applied_state=desired,
            message="Dry run: registry value would be updated.",
            timestamp=time.time(),
        )

    # Write target value
    type_map = {
        "REG_DWORD": winreg.REG_DWORD,
        "REG_SZ": winreg.REG_SZ,
        "REG_MULTI_SZ": winreg.REG_MULTI_SZ,
    }
    reg_type = type_map.get(desired.get("type", "REG_DWORD"), winreg.REG_DWORD)
    try:
        with winreg.CreateKeyEx(root, sub_key, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as hkey:
            winreg.SetValueEx(hkey, val_name, 0, reg_type, desired.get("value"))
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.SUCCESS,
            target=target,
            previous_state=prev_state,
            applied_state=desired,
            message="Registry value applied successfully.",
            timestamp=time.time(),
        )
    except Exception as exc:
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.FAILED,
            target=target,
            previous_state=prev_state,
            message=f"Registry write failed: {exc}",
            timestamp=time.time(),
        )


def rollback_registry_action(inverse_record: dict[str, Any]) -> ActionResult:
    """Restore previous registry value recorded in ledger."""
    target = inverse_record.get("target", "")
    restore_state = inverse_record.get("restore_state", {})
    val_name = os.path.basename(target)
    key_path = os.path.dirname(target)

    if os.name != "nt":
        return ActionResult(
            item_id=inverse_record.get("item_id", ""),
            status=ActionStatus.ROLLED_BACK,
            target=target,
            message="Simulated rollback on non-Windows",
            timestamp=time.time(),
        )

    root_map = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER, "HKU": winreg.HKEY_USERS}
    parts = key_path.split("\\", 1)
    root = root_map.get(parts[0], winreg.HKEY_LOCAL_MACHINE)
    sub_key = parts[1] if len(parts) > 1 else ""

    try:
        if restore_state.get("_DID_NOT_EXIST"):
            with winreg.OpenKey(root, sub_key, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as hkey:
                winreg.DeleteValue(hkey, val_name)
        else:
            type_map = {"REG_DWORD": winreg.REG_DWORD, "REG_SZ": winreg.REG_SZ, "REG_MULTI_SZ": winreg.REG_MULTI_SZ}
            reg_type = type_map.get(restore_state.get("type", "REG_DWORD"), winreg.REG_DWORD)
            with winreg.CreateKeyEx(root, sub_key, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as hkey:
                winreg.SetValueEx(hkey, val_name, 0, reg_type, restore_state.get("value"))
        return ActionResult(
            item_id=inverse_record.get("item_id", ""),
            status=ActionStatus.ROLLED_BACK,
            target=target,
            message="Registry value restored to previous state.",
            timestamp=time.time(),
        )
    except Exception as exc:
        return ActionResult(
            item_id=inverse_record.get("item_id", ""),
            status=ActionStatus.FAILED,
            target=target,
            message=f"Rollback failed: {exc}",
            timestamp=time.time(),
        )
