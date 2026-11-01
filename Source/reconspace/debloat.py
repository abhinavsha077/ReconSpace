"""ReconSpace ReviOS / WinUtil Windows Debloat and System Tweaks Engine.

Provides safe, reversible toggles to eliminate telemetry, Start menu Bing ads,
lock screen recommendations, and background edge preloading.
Always creates a .reg backup prior to mutating any registry key.
"""

from __future__ import annotations

import os
import sys
import time
from typing import Any

IS_WINDOWS = sys.platform == "win32"

if IS_WINDOWS:
    import ctypes
    from ctypes import wintypes
    import winreg

    advapi32 = ctypes.windll.advapi32
    KEY_SET_VALUE = 0x0002
    REG_DWORD_CONST = 4
    REG_SZ_CONST = 1
else:
    ctypes = None  # type: ignore
    winreg = None  # type: ignore
    advapi32 = None  # type: ignore
    wintypes = None  # type: ignore

HIVE_MAP = {
    "HKCU": 0x80000001,  # winreg.HKEY_CURRENT_USER
    "HKLM": 0x80000002,  # winreg.HKEY_LOCAL_MACHINE
}

# Registry Tweak Definitions inspired by ReviOS and WinUtil
DEBLOAT_TWEAKS = [
    {
        "id": "bing_search",
        "title": "Disable Bing in Start Search",
        "description": "Stops Windows from sending local search queries to Bing and removes web advertisements and suggestions from the Start menu.",
        "category": "privacy",
        "keys": [
            {
                "hive": "HKCU",
                "path": r"Software\Policies\Microsoft\Windows\Explorer",
                "name": "DisableSearchBoxSuggestions",
                "type": "REG_DWORD",
                "stripped_value": 1,
                "default_value": 0,
            },
            {
                "hive": "HKCU",
                "path": r"Software\Microsoft\Windows\CurrentVersion\Search",
                "name": "BingSearchEnabled",
                "type": "REG_DWORD",
                "stripped_value": 0,
                "default_value": 1,
            },
        ],
    },
    {
        "id": "telemetry",
        "title": "Disable Diagnostic Telemetry",
        "description": "Sets telemetry collection to security/minimal level (0) to prevent background diagnostic data uploads to Microsoft.",
        "category": "privacy",
        "keys": [
            {
                "hive": "HKLM",
                "path": r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
                "name": "AllowTelemetry",
                "type": "REG_DWORD",
                "stripped_value": 0,
                "default_value": 1,
            },
        ],
    },
    {
        "id": "lockscreen_ads",
        "title": "Disable Lockscreen Ads & Suggestions",
        "description": "Disables tips, tricks, and sponsored app recommendations on the Windows lock screen and Settings app.",
        "category": "ads",
        "keys": [
            {
                "hive": "HKCU",
                "path": r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                "name": "RotatingLockScreenOverlayEnabled",
                "type": "REG_DWORD",
                "stripped_value": 0,
                "default_value": 1,
            },
            {
                "hive": "HKCU",
                "path": r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                "name": "SubscribedContent-338387Enabled",
                "type": "REG_DWORD",
                "stripped_value": 0,
                "default_value": 1,
            },
            {
                "hive": "HKLM",
                "path": r"SOFTWARE\Policies\Microsoft\Windows\CloudContent",
                "name": "DisableWindowsConsumerFeatures",
                "type": "REG_DWORD",
                "stripped_value": 1,
                "default_value": 0,
            },
        ],
    },
    {
        "id": "edge_preload",
        "title": "Disable Edge Background Preloading",
        "description": "Prevents Microsoft Edge from running background helper processes and boosting startup when Edge is not actively running.",
        "category": "performance",
        "keys": [
            {
                "hive": "HKLM",
                "path": r"SOFTWARE\Policies\Microsoft\Edge",
                "name": "StartupBoostEnabled",
                "type": "REG_DWORD",
                "stripped_value": 0,
                "default_value": 1,
            },
            {
                "hive": "HKLM",
                "path": r"SOFTWARE\Policies\Microsoft\Edge",
                "name": "BackgroundModeEnabled",
                "type": "REG_DWORD",
                "stripped_value": 0,
                "default_value": 1,
            },
        ],
    },
    {
        "id": "activity_history",
        "title": "Disable Activity History Tracking",
        "description": "Prevents Windows from recording timeline activities and transmitting user tasks across devices.",
        "category": "privacy",
        "keys": [
            {
                "hive": "HKLM",
                "path": r"SOFTWARE\Policies\Microsoft\Windows\System",
                "name": "PublishUserActivities",
                "type": "REG_DWORD",
                "stripped_value": 0,
                "default_value": 1,
            },
            {
                "hive": "HKLM",
                "path": r"SOFTWARE\Policies\Microsoft\Windows\System",
                "name": "UploadUserActivities",
                "type": "REG_DWORD",
                "stripped_value": 0,
                "default_value": 1,
            },
        ],
    },
]


def _get_hive_constant(hive_str: str) -> int:
    return HIVE_MAP.get(hive_str.upper(), 0x80000001)


def _read_reg_value(hive: str, path: str, name: str) -> Any | None:
    if not IS_WINDOWS or not winreg:
        return None
    try:
        hkey = _get_hive_constant(hive)
        with winreg.OpenKey(hkey, path, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, name)
            return val
    except (FileNotFoundError, OSError, PermissionError):
        return None


def _write_registry_value(hive: str, path: str, name: str, reg_type: str, target_val: Any) -> tuple[bool, str]:
    """Write registry value using Win32 advapi32 APIs to avoid destructive python bindings."""
    if not IS_WINDOWS or not advapi32:
        return False, "Registry write requires Windows."

    hkey_root = _get_hive_constant(hive)
    hkey = wintypes.HANDLE()

    res = advapi32.RegCreateKeyExW(
        hkey_root,
        path,
        0,
        None,
        0,
        KEY_SET_VALUE,
        None,
        ctypes.byref(hkey),
        None,
    )
    if res != 0:
        if res == 5:
            return False, f"Permission denied for {hive}\\{path}. Administrator rights required."
        return False, f"Failed to access registry path ({res})"

    try:
        if reg_type == "REG_DWORD":
            val_dw = wintypes.DWORD(int(target_val))
            set_res = advapi32.RegSetValueExW(
                hkey,
                name,
                0,
                REG_DWORD_CONST,
                ctypes.byref(val_dw),
                ctypes.sizeof(val_dw),
            )
        else:
            val_str = str(target_val)
            buf = ctypes.create_unicode_buffer(val_str)
            set_res = advapi32.RegSetValueExW(
                hkey,
                name,
                0,
                REG_SZ_CONST,
                buf,
                (len(val_str) + 1) * 2,
            )

        if set_res != 0:
            if set_res == 5:
                return False, f"Permission denied for {hive}\\{path}\\{name}."
            return False, f"RegSetValue error ({set_res})"
        return True, ""
    finally:
        advapi32.RegCloseKey(hkey)


def get_tweak_status(tweak_id: str) -> dict[str, Any] | None:
    tweak = next((t for t in DEBLOAT_TWEAKS if t["id"] == tweak_id), None)
    if not tweak:
        return None

    if not IS_WINDOWS:
        return {
            "id": tweak["id"],
            "title": tweak["title"],
            "description": tweak["description"],
            "category": tweak["category"],
            "active": False,
            "supported": False,
            "keys_status": [],
        }

    keys_status = []
    active_count = 0
    for k in tweak["keys"]:
        val = _read_reg_value(k["hive"], k["path"], k["name"])
        is_stripped = val == k["stripped_value"]
        if is_stripped:
            active_count += 1
        keys_status.append({
            "hive": k["hive"],
            "path": k["path"],
            "name": k["name"],
            "current_value": val,
            "target_value": k["stripped_value"],
            "is_stripped": is_stripped,
        })

    is_active = active_count == len(tweak["keys"]) and len(tweak["keys"]) > 0

    return {
        "id": tweak["id"],
        "title": tweak["title"],
        "description": tweak["description"],
        "category": tweak["category"],
        "active": is_active,
        "supported": True,
        "keys_status": keys_status,
    }


def list_all_tweaks() -> list[dict[str, Any]]:
    return [get_tweak_status(t["id"]) for t in DEBLOAT_TWEAKS if t is not None]  # type: ignore


def create_registry_backup(tweak: dict[str, Any], backup_dir: str | None = None) -> str:
    """Export the existing state of keys to a .reg file before modification."""
    if backup_dir is None:
        backup_dir = os.path.join(os.environ.get("LOCALAPPDATA", "."), "ReconSpace", "backups")
    os.makedirs(backup_dir, exist_ok=True)

    timestamp = int(time.time())
    file_path = os.path.join(backup_dir, f"debloat_backup_{tweak['id']}_{timestamp}.reg")

    lines = ["Windows Registry Editor Version 5.00", ""]
    for k in tweak["keys"]:
        current_val = _read_reg_value(k["hive"], k["path"], k["name"])
        hive_full = "HKEY_CURRENT_USER" if k["hive"] == "HKCU" else "HKEY_LOCAL_MACHINE"
        lines.append(f"[{hive_full}\\{k['path']}]")
        if current_val is not None:
            if k["type"] == "REG_DWORD":
                lines.append(f'"{k["name"]}"=dword:{int(current_val):08x}')
            else:
                lines.append(f'"{k["name"]}"="{current_val}"')
        else:
            lines.append(f'"{k["name"]}"=-')
        lines.append("")

    with open(file_path, "w", encoding="utf-8") as f:
        f.write("\r\n".join(lines))

    return file_path


def apply_debloat_tweak(tweak_id: str, enable: bool) -> tuple[bool, str]:
    """Apply or revert a debloat tweak.

    enable=True sets stripped/optimized value.
    enable=False restores default Windows value.
    """
    tweak = next((t for t in DEBLOAT_TWEAKS if t["id"] == tweak_id), None)
    if not tweak:
        return False, f"Unknown tweak: {tweak_id}"

    if not IS_WINDOWS or not advapi32:
        return False, "Debloat tweaks require a Windows operating system."

    # Backup before any changes
    try:
        backup_file = create_registry_backup(tweak)
    except Exception as exc:
        return False, f"Failed to create registry backup point: {exc}"

    errors = []

    for k in tweak["keys"]:
        target_val = k["stripped_value"] if enable else k["default_value"]
        ok, err = _write_registry_value(k["hive"], k["path"], k["name"], k["type"], target_val)
        if not ok:
            errors.append(err)

    if errors:
        return False, "; ".join(errors)

    action_label = "applied (stripped)" if enable else "restored (Windows default)"
    return True, f"Tweak '{tweak['title']}' {action_label}. Backup saved to: {os.path.basename(backup_file)}"


def generate_powershell_recipe(tweak_id: str, enable: bool) -> str:
    """Generate plain-text copyable PowerShell command for transparency."""
    tweak = next((t for t in DEBLOAT_TWEAKS if t["id"] == tweak_id), None)
    if not tweak:
        return ""

    lines = [f"# Recipe: {tweak['title']} ({'Enable/Strip' if enable else 'Restore Default'})"]
    for k in tweak["keys"]:
        ps_drive = "HKCU:" if k["hive"] == "HKCU" else "HKLM:"
        full_path = f"{ps_drive}\\{k['path']}"
        target_val = k["stripped_value"] if enable else k["default_value"]
        lines.append(f"if (-not (Test-Path '{full_path}')) {{ New-Item -Path '{full_path}' -Force | Out-Null }}")
        lines.append(f"Set-ItemProperty -Path '{full_path}' -Name '{k['name']}' -Value {target_val} -Type DWord -Force")

    return "\n".join(lines)
