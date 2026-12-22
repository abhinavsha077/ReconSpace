from __future__ import annotations

import ctypes
import os
import shutil
import time
import winreg
from dataclasses import dataclass, field
from typing import Any

from ..storage_media import is_mechanical
from .base import ActionPlanItem, ActionResult, ActionStatus, ActionType
from .safety import get_battery_status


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


_CACHED_HARDWARE_PROFILE: HardwareProfile | None = None
PAGEFILE_TARGET = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PagingFiles"


def detect_hardware_profile(force_refresh: bool = False) -> HardwareProfile:
    global _CACHED_HARDWARE_PROFILE
    if _CACHED_HARDWARE_PROFILE is not None and not force_refresh:
        return _CACHED_HARDWARE_PROFILE

    ram = get_installed_ram_bytes()
    sys_drive = os.environ.get("SystemDrive", "C:")

    # A built-in battery means a laptop or tablet. A desktop on a USB UPS also matches, which
    # only means ReconSpace will not offer to turn its hibernation off.
    is_laptop = bool(get_battery_status().get("has_battery"))
    chassis_types = [10] if is_laptop else [3]
    is_ssd = is_mechanical(sys_drive + "\\") is not True

    profile = HardwareProfile(
        ram_bytes=ram,
        is_ssd=is_ssd,
        is_laptop=is_laptop,
        chassis_types=chassis_types,
        system_drive=sys_drive,
    )
    _CACHED_HARDWARE_PROFILE = profile
    return profile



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


def pagefile_blocker(target: str, system_drive: str = "C:") -> str:
    """Why this PC should keep its current pagefile, or '' if the change is reasonable."""
    try:
        current = read_registry_state(PAGEFILE_TARGET).get("value") or []
    except (OSError, ValueError):
        return "The current pagefile setting could not be read."
    drive = system_drive.lower()
    if any(entry and not entry.lower().startswith((drive, "?:")) for entry in current):
        return "Your pagefile is already on another drive; moving it back would use system drive space."
    sizes = target.split()[1:]
    if sizes:
        try:
            free = shutil.disk_usage(system_drive + "\\").free
        except OSError:
            return "Free space on the system drive could not be checked."
        if free < (int(sizes[-1]) + 10 * 1024) * 1024 * 1024:
            return f"Only {free // 1024**3} GB is free on {system_drive}; this pagefile could fill the drive."
    return ""


def hibernation_enabled() -> bool:
    """Whether hibernation is on right now."""
    try:
        state = read_registry_state(r"HKLM\SYSTEM\CurrentControlSet\Control\Power\HibernateEnabled")
        return bool(state["value"]) if "value" in state else os.path.exists(os.environ.get("SystemDrive", "C:") + "\\hiberfil.sys")
    except (OSError, ValueError):
        return False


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
            description=f"Sets SvcHostSplitThresholdInKB to {svchost_kb:,} KB so Windows groups services into fewer svchost.exe processes. Takes effect after a restart.",
            target=r"HKLM\SYSTEM\CurrentControlSet\Control\SvcHostSplitThresholdInKB",
            desired_state={"value": svchost_kb, "type": "REG_DWORD"},
            estimated_benefit="Fewer background processes and slightly less memory use. Grouped services also restart together if one crashes.",
            requires_elevation=True,
        ))

        # 2. Pagefile Sizing. Windows' own management is the right choice for most PCs, so this
        # is never preselected, and it is blocked where it could fill the system drive.
        pf_target = compute_pagefile_target(prof.ram_bytes, prof.system_drive)
        items.append(ActionPlanItem(
            id="TUNE-PAGEFILE",
            action_type=ActionType.REGISTRY_SET,
            category="system_tuning",
            title="Configure Memory Management Pagefile",
            description=f"Set PagingFiles to '{pf_target}' directly in registry to bypass WMI bugs.",
            target=PAGEFILE_TARGET,
            desired_state={"value": [pf_target], "type": "REG_MULTI_SZ"},
            estimated_benefit="Avoids pagefile growth pauses under heavy memory load. Uses disk space; needs a restart.",
            requires_elevation=True,
            metadata={"blocked_reason": pagefile_blocker(pf_target, prof.system_drive), "restart_required": True},
        ))

        # 3. Hibernation & Fast Startup
        hib_action = compute_hibernation_policy(prof)
        if hib_action == "DISABLE":
            items.append(ActionPlanItem(
                id="TUNE-HIBERNATE",
                action_type=ActionType.POWER_HIBERNATION,
                category="system_tuning",
                title="Disable Desktop Hibernation",
                description="Removes hiberfil.sys. This also turns off Fast Startup, so a cold boot may take a little longer.",
                target="powercfg -h off",
                desired_state={"enabled": False},
                estimated_benefit=f"Frees the hibernation file, typically about {max(1, round(prof.ram_bytes * 0.4 / 1024**3))} GB on this PC.",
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
            estimated_benefit="Removes the network packet cap Windows applies while media is playing. Rarely noticeable outside games.",
            requires_elevation=True,
        ))

        items.append(ActionPlanItem(
            id="TUNE-SYS-RESPONSIVE",
            action_type=ActionType.REGISTRY_SET,
            category="latency_tuning",
            title="Reserve Less CPU for Background Media Tasks",
            description="Sets SystemResponsiveness to 10, lowering the CPU share held back for background work while media or games run.",
            target=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\SystemResponsiveness",
            desired_state={"value": 10, "type": "REG_DWORD"},
            estimated_benefit="Small gain for games and audio apps that use the Windows multimedia scheduler.",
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
            estimated_benefit="Shorter shutdowns when a service hangs. Services that save slowly, such as databases, get less time.",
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
            estimated_benefit="Can reduce latency on supported graphics cards. Needs a recent driver and a restart.",
            requires_elevation=True,
        ))

        return items


_REG_ROOTS = {
    "HKLM": winreg.HKEY_LOCAL_MACHINE,
    "HKCU": winreg.HKEY_CURRENT_USER,
    "HKU": winreg.HKEY_USERS,
}
_REG_TYPES = {
    "REG_DWORD": winreg.REG_DWORD,
    "REG_QWORD": winreg.REG_QWORD,
    "REG_SZ": winreg.REG_SZ,
    "REG_EXPAND_SZ": winreg.REG_EXPAND_SZ,
    "REG_MULTI_SZ": winreg.REG_MULTI_SZ,
    "REG_BINARY": winreg.REG_BINARY,
}
_REG_TYPE_NAMES = {number: name for name, number in _REG_TYPES.items()}


def split_registry_target(target: str) -> tuple[int, str, str]:
    """Split ``HKLM\\Key\\Value`` into (root, subkey, value name)."""
    key_path, _, name = target.rpartition("\\")
    root_name, _, sub_key = key_path.partition("\\")
    if root_name not in _REG_ROOTS or not sub_key or not name:
        raise ValueError(f"Unsupported registry target: {target}")
    # Regedit shows the unnamed value as "(Default)", but its real name is empty.
    return _REG_ROOTS[root_name], sub_key, "" if name.lower() == "(default)" else name


def read_registry_state(target: str) -> dict[str, Any]:
    """Current value and type, or a marker saying the value does not exist."""
    root, sub_key, name = split_registry_target(target)
    try:
        with winreg.OpenKey(root, sub_key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            value, kind = winreg.QueryValueEx(key, name)
    except FileNotFoundError:
        try:
            with winreg.OpenKey(root, sub_key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
                return {"_DID_NOT_EXIST": True}
        except FileNotFoundError:
            return {"_DID_NOT_EXIST": True, "_KEY_DID_NOT_EXIST": True}
    if kind not in _REG_TYPE_NAMES:
        raise ValueError(f"unsupported registry value type {kind}; cannot guarantee rollback")
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).hex()  # keep the ledger JSON-safe
    return {"value": value, "type": _REG_TYPE_NAMES[kind]}


def write_registry_state(target: str, state: dict[str, Any]) -> None:
    """Write a value, or remove it when the recorded state says it never existed."""
    root, sub_key, name = split_registry_target(target)
    access = winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
    if state.get("_DID_NOT_EXIST"):
        try:
            with winreg.OpenKey(root, sub_key, 0, access) as key:
                winreg.DeleteValue(key, name)
        except FileNotFoundError:
            pass  # already gone
        if state.get("_KEY_DID_NOT_EXIST"):
            # An empty InprocServer32 key alone still changes the context menu, so remove it too.
            _delete_empty_key(root, sub_key)
        return
    kind = state.get("type", "REG_DWORD")
    value = state.get("value")
    if kind == "REG_BINARY" and isinstance(value, str):
        value = bytes.fromhex(value)
    with winreg.CreateKeyEx(root, sub_key, 0, access) as key:
        winreg.SetValueEx(key, name, 0, _REG_TYPES[kind], value)


def _delete_empty_key(root: int, sub_key: str) -> None:
    try:
        with winreg.OpenKey(root, sub_key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            subkeys, values, _ = winreg.QueryInfoKey(key)
        if not subkeys and not values:
            winreg.DeleteKeyEx(root, sub_key, winreg.KEY_WOW64_64KEY, 0)
    except OSError:
        pass


def execute_registry_action(item: ActionPlanItem, dry_run: bool = False) -> ActionResult:
    """Apply a REGISTRY_SET action and record its previous state."""
    desired = item.desired_state

    def result(status: ActionStatus, message: str, previous: dict[str, Any] | None = None) -> ActionResult:
        return ActionResult(
            item_id=item.id, status=status, target=item.target, previous_state=previous or {},
            applied_state=desired if status != ActionStatus.FAILED else {}, message=message, timestamp=time.time(),
        )

    try:
        previous = read_registry_state(item.target)
    except (OSError, ValueError) as exc:
        return result(ActionStatus.FAILED, f"Failed to query registry: {exc}")
    if previous.get("value") == desired.get("value") and previous.get("type") == desired.get("type"):
        return result(ActionStatus.SKIPPED_ALREADY_CONFIGURED, "Registry value is already in desired state.", previous)
    if dry_run:
        return result(ActionStatus.SUCCESS, "Dry run: registry value would be updated.", previous)
    try:
        write_registry_state(item.target, desired)
    except PermissionError:
        return result(ActionStatus.FAILED, "Windows denied the change; run ReconSpace as administrator.", previous)
    except (OSError, ValueError, TypeError) as exc:
        return result(ActionStatus.FAILED, f"Registry write failed: {exc}", previous)
    return result(ActionStatus.SUCCESS, "Registry value applied successfully.", previous)


def rollback_registry_action(inverse_record: dict[str, Any]) -> ActionResult:
    """Restore previous registry value recorded in ledger."""
    target = inverse_record.get("target", "")
    try:
        write_registry_state(target, inverse_record.get("restore_state") or {})
        status, message = ActionStatus.ROLLED_BACK, "Registry value restored to previous state."
    except PermissionError:
        status, message = ActionStatus.FAILED, "Windows denied the change; run ReconSpace as administrator."
    except (OSError, ValueError, TypeError, KeyError) as exc:
        status, message = ActionStatus.FAILED, f"Rollback failed: {exc}"
    return ActionResult(item_id=inverse_record.get("item_id", ""), status=status, target=target, message=message, timestamp=time.time())
