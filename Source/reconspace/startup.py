"""Startup manager: list what starts with Windows and switch items on or off.

Uses the same switches as Task Manager, so nothing is deleted: an item that is turned off
keeps its entry and can be turned on again here or in Task Manager.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import time
from typing import Any, Iterator

from .actions.safety import is_user_admin
from .commandline import absolute_target_exists, extract_windows_executable

IS_WINDOWS = os.name == "nt"
if IS_WINDOWS:
    import winreg

_RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
_APPROVED = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"
_STORE = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData"
# Turning these off leaves the PC without its security status and alerts.
_LOCKED = {"securityhealth": "Windows Security needs this."}


def file_description(path: str) -> str:
    """The product name stored inside a program, such as "Google Chrome"."""
    if not IS_WINDOWS or not path:
        return ""
    version = ctypes.windll.version
    size = version.GetFileVersionInfoSizeW(path, None)
    if not size:
        return ""
    data = ctypes.create_string_buffer(size)
    if not version.GetFileVersionInfoW(path, 0, size, data):
        return ""
    value, length = ctypes.c_void_p(), ctypes.c_uint()
    if not version.VerQueryValueW(data, "\\VarFileInfo\\Translation", ctypes.byref(value), ctypes.byref(length)) or length.value < 4:
        return ""
    language, codepage = (ctypes.c_ushort * 2).from_address(value.value)
    for field in ("FileDescription", "ProductName"):
        if version.VerQueryValueW(data, f"\\StringFileInfo\\{language:04x}{codepage:04x}\\{field}", ctypes.byref(value), ctypes.byref(length)) and length.value:
            text = ctypes.wstring_at(value.value).strip()
            if text:
                return text
    return ""


def resolve_resource(text: str, package: str = "") -> str:
    """Turn a packaged app's resource reference into readable text."""
    if text.startswith("ms-resource:") and package:
        path = text[len("ms-resource:"):].strip("/")
        if not text.startswith("ms-resource://"):
            path = f"{package.split('_')[0]}/{path if '/' in path else 'Resources/' + path}"
        text = f"@{{{package}?ms-resource://{path}}}"
    if not text.startswith("@"):
        return text
    output = ctypes.create_unicode_buffer(512)
    return output.value if ctypes.windll.shlwapi.SHLoadIndirectString(text, output, 512, None) == 0 else ""


def _values(root: int, path: str, view: int = 0) -> Iterator[tuple[str, Any]]:
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ | view) as key:
            for index in range(winreg.QueryInfoKey(key)[1]):
                name, value, _ = winreg.EnumValue(key, index)
                yield name, value
    except OSError:
        return


def _subkeys(root: int, path: str) -> list[str]:
    try:
        with winreg.OpenKey(root, path) as key:
            return [winreg.EnumKey(key, index) for index in range(winreg.QueryInfoKey(key)[0])]
    except OSError:
        return []


def _entries() -> Iterator[dict[str, Any]]:
    """Every startup entry with the registry switch that controls it."""
    user, machine = winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE
    for root, view, switch in (
        (user, 0, "Run"), (machine, winreg.KEY_WOW64_64KEY, "Run"), (machine, winreg.KEY_WOW64_32KEY, "Run32"),
    ):
        for name, command in _values(root, _RUN, view):
            if name and str(command).strip():
                yield {"name": name, "command": str(command), "root": root, "switch": f"{_APPROVED}\\{switch}", "value": name}
    for root, base in ((user, os.environ.get("APPDATA")), (machine, os.environ.get("PROGRAMDATA"))):
        folder = os.path.join(base or "", r"Microsoft\Windows\Start Menu\Programs\Startup")
        try:
            names = sorted(os.listdir(folder)) if base else []
        except OSError:
            names = []
        for name in names:
            if name.lower() != "desktop.ini":
                yield {"name": name, "command": os.path.join(folder, name), "root": root, "switch": f"{_APPROVED}\\StartupFolder", "value": name}
    for family in _subkeys(user, _STORE):
        for task in _subkeys(user, f"{_STORE}\\{family}"):
            path = f"{_STORE}\\{family}\\{task}"
            if any(name == "State" for name, _ in _values(user, path)):
                yield {"name": task, "command": "", "root": user, "switch": path, "value": "State", "family": family}


def _store_names() -> dict[str, str]:
    from .apps import packaged_apps

    return {app["family"].lower(): app["name"] for app in packaged_apps()}


def list_startup() -> list[dict[str, Any]]:
    """Startup items, enabled ones first. Reads only."""
    if not IS_WINDOWS:
        return []
    admin, store, switches, items = is_user_admin(), None, {}, []
    for entry in _entries():
        machine = entry["root"] == winreg.HKEY_LOCAL_MACHINE
        item = {
            "id": hashlib.sha256(f"{entry['root']}|{entry['switch']}|{entry['value']}".lower().encode()).hexdigest()[:16],
            "entry": entry["name"], "command": entry["command"], "all_users": machine,
            "locked_reason": _LOCKED.get(entry["name"].lower(), ""), "missing": False,
        }
        if "family" in entry:
            store = _store_names() if store is None else store
            title = store.get(entry["family"].lower())
            if not title:
                continue  # left behind by an app that is no longer installed
            state = dict(_values(entry["root"], entry["switch"])).get("State")
            item.update(name=title, enabled=state in (2, 4), source="Store app")
            if state in (3, 4):
                item["locked_reason"] = "Set by your organization."
        else:
            key = (entry["root"], entry["switch"])
            if key not in switches:
                # Every reader, 32-bit entries included, uses the 64-bit copy of these switches.
                switches[key] = {name.lower(): value for name, value in _values(*key, winreg.KEY_WOW64_64KEY)}
            flag = switches[key].get(entry["value"].lower())
            folder = entry["switch"].endswith("StartupFolder")
            target = entry["command"] if folder else extract_windows_executable(entry["command"])
            shown = os.path.splitext(entry["name"])[0] if folder else file_description(target) or entry["name"]
            item.update(
                name=shown, source="Startup folder" if folder else "Registry",
                # Windows marks "off" by setting the lowest bit of the first byte.
                enabled=not (isinstance(flag, bytes) and flag and flag[0] & 1),
                missing=not folder and absolute_target_exists(target) is False,
            )
        item["needs_admin"] = machine and not admin
        item["_entry"] = entry
        items.append(item)
    items.sort(key=lambda i: (not i["enabled"], i["name"].lower()))
    return items


def public(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{key: value for key, value in item.items() if not key.startswith("_")} for item in items]


def set_startup(item_id: str, enabled: bool) -> dict[str, Any]:
    """Switch one listed item. The caller names an ID; registry paths come from the list above."""
    item = next((i for i in list_startup() if i["id"] == item_id), None)
    if item is None:
        return {"ok": False, "error": "That startup item no longer exists. Refresh the list."}
    if item["locked_reason"]:
        return {"ok": False, "error": item["locked_reason"]}
    entry = item["_entry"]
    if item["enabled"] != enabled:
        if "family" in entry:
            changes: list[tuple[str, int, Any]] = [("State", winreg.REG_DWORD, 2 if enabled else 1)]
            if enabled:
                changes.append(("UserEnabledStartupOnce", winreg.REG_DWORD, 1))
        else:
            # Byte 0 is the switch; the last eight bytes are when it was turned off.
            off_time = int((time.time() + 11644473600) * 10_000_000).to_bytes(8, "little")
            data = bytes([2]) + bytes(11) if enabled else bytes([3, 0, 0, 0]) + off_time
            changes = [(entry["value"], winreg.REG_BINARY, data)]
        try:
            with winreg.CreateKeyEx(entry["root"], entry["switch"], 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as key:
                for name, kind, value in changes:
                    winreg.SetValueEx(key, name, 0, kind, value)
        except PermissionError:
            return {"ok": False, "error": "This item starts for every user, so changing it needs administrator rights."}
        except OSError as exc:
            return {"ok": False, "error": f"Windows refused the change: {exc}"}
    return {"ok": True, "name": item["name"], "enabled": enabled, "message": f"{item['name']} {'will start' if enabled else 'no longer starts'} with Windows."}
