"""ReconSpace ReviOS / WinUtil Windows Debloat and System Tweaks Engine.

Provides safe, reversible toggles to eliminate telemetry, Start menu Bing ads,
lock screen recommendations, and background edge preloading.
Always creates a .reg backup prior to mutating any registry key.
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any

IS_WINDOWS = sys.platform == "win32"

if IS_WINDOWS:
    import winreg
else:
    winreg = None  # type: ignore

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
    if not IS_WINDOWS or not winreg:
        return False, "Registry write requires Windows."
    kind, value = (winreg.REG_DWORD, int(target_val)) if reg_type == "REG_DWORD" else (winreg.REG_SZ, str(target_val))
    try:
        with winreg.CreateKeyEx(_get_hive_constant(hive), path, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, name, 0, kind, value)
    except PermissionError:
        return False, f"Permission denied for {hive}\\{path}. Administrator rights required."
    except OSError as exc:
        return False, f"Could not write {hive}\\{path}\\{name}: {exc}"
    return True, ""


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
    snapshot: list[dict[str, Any]] = []
    for k in tweak["keys"]:
        current_val = _read_reg_value(k["hive"], k["path"], k["name"])
        snapshot.append({"hive": k["hive"], "path": k["path"], "name": k["name"], "value": current_val})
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

    # newline="" keeps the explicit CRLFs; text mode would double the carriage returns and
    # regedit would refuse the file.
    with open(file_path, "w", encoding="utf-8", newline="") as f:
        f.write("\r\n".join(lines))
    state_path = _state_path(tweak["id"], backup_dir)
    if not os.path.exists(state_path):  # keep the original state if a tweak is applied twice
        with open(state_path, "w", encoding="utf-8") as f:
            json.dump(snapshot, f, indent=2)

    return file_path


def _state_path(tweak_id: str, backup_dir: str | None = None) -> str:
    folder = backup_dir or os.path.join(os.environ.get("LOCALAPPDATA", "."), "ReconSpace", "backups")
    return os.path.join(folder, f"debloat_original_{tweak_id}.json")


def _original_values(tweak: dict[str, Any]) -> list[Any]:
    """Values from before the tweak was applied; None means the value did not exist."""
    try:
        with open(_state_path(tweak["id"]), encoding="utf-8") as f:
            saved = {(row["hive"], row["path"], row["name"]): row["value"] for row in json.load(f)}
    except (OSError, ValueError, KeyError, TypeError):
        saved = {}
    # With no record, Windows' own default for these values is "not set".
    values = [saved.get((k["hive"], k["path"], k["name"])) for k in tweak["keys"]]
    return [None if value == k["stripped_value"] else value for value, k in zip(values, tweak["keys"])]


def _restore_value(key: dict[str, Any], value: Any) -> tuple[bool, str]:
    if value is not None:
        return _write_registry_value(key["hive"], key["path"], key["name"], key["type"], value)
    try:
        with winreg.OpenKey(_get_hive_constant(key["hive"]), key["path"], 0, winreg.KEY_SET_VALUE) as handle:
            winreg.DeleteValue(handle, key["name"])
    except FileNotFoundError:
        pass
    except OSError as exc:
        if getattr(exc, "winerror", None) == 5:
            return False, f"Permission denied for {key['hive']}\\{key['path']}. Administrator rights required."
        return False, f"Could not restore {key['name']}: {exc}"
    return True, ""


def apply_debloat_tweak(tweak_id: str, enable: bool) -> tuple[bool, str]:
    """Apply or revert a debloat tweak.

    enable=True sets stripped/optimized value.
    enable=False restores default Windows value.
    """
    tweak = next((t for t in DEBLOAT_TWEAKS if t["id"] == tweak_id), None)
    if not tweak:
        return False, f"Unknown tweak: {tweak_id}"

    if not IS_WINDOWS or not winreg:
        return False, "Debloat tweaks require a Windows operating system."

    if not enable:
        errors = [err for k, value in zip(tweak["keys"], _original_values(tweak)) for ok, err in [_restore_value(k, value)] if not ok]
        if errors:
            return False, "; ".join(dict.fromkeys(errors))
        try:
            os.remove(_state_path(tweak_id))
        except OSError:
            pass
        return True, f"Tweak '{tweak['title']}' restored to how it was before."

    # Backup before any changes
    before = [_read_reg_value(k["hive"], k["path"], k["name"]) for k in tweak["keys"]]
    try:
        backup_file = create_registry_backup(tweak)
    except Exception as exc:
        return False, f"Failed to create registry backup point: {exc}"

    for index, k in enumerate(tweak["keys"]):
        ok, err = _write_registry_value(k["hive"], k["path"], k["name"], k["type"], k["stripped_value"])
        if not ok:
            # All or nothing: put back what this attempt already changed.
            for done, value in zip(tweak["keys"][:index], before):
                _restore_value(done, value)
            return False, err

    return True, f"Tweak '{tweak['title']}' applied. Backup saved to: {os.path.basename(backup_file)}"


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
