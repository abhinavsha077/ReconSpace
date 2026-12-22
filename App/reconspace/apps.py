"""Installed apps: list them, run their own uninstaller, and find what was left behind.

Desktop apps are removed by the uninstaller they registered with Windows, exactly as
Settings does. The browser only sends an ID, never a command.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import re
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from typing import Any

IS_WINDOWS = os.name == "nt"
if IS_WINDOWS:
    import winreg

_UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
_PACKAGES = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"
_GUID = re.compile(r"\{[0-9A-Fa-f-]{36}\}")
_PACKAGE_NAME = re.compile(r"[A-Za-z0-9.~_-]+")

# Removing these breaks Windows features or other apps.
_KEEP_PACKAGES = {
    "microsoft.windowsstore", "microsoft.storepurchaseapp", "microsoft.desktopappinstaller", "microsoft.sechealthui",
    "microsoft.microsoftedge.stable", "microsoft.webpimageextension", "microsoft.heifimageextension",
}
# Shipped with Windows and safe to remove; each can be installed again from the Store.
_PREINSTALLED = {
    "microsoft.bingnews", "microsoft.bingweather", "microsoft.bingsearch", "microsoft.gethelp", "microsoft.getstarted",
    "microsoft.microsoftsolitairecollection", "microsoft.people", "microsoft.windowsfeedbackhub", "microsoft.windowsmaps",
    "microsoft.zunevideo", "microsoft.zunemusic", "microsoft.mixedreality.portal", "microsoft.microsoft3dviewer", "microsoft.skypeapp",
    "microsoft.microsoftofficehub", "microsoft.office.onenote", "microsoft.todos", "microsoft.windows.devhome", "microsoft.549981c3f5f10",
    "microsoft.copilot", "microsoft.startexperiencesapp", "microsoft.windowscommunicationsapps", "microsoft.powerautomatedesktop",
    "microsoftcorporationii.microsoftfamily", "clipchamp.clipchamp", "microsoft.xboxapp", "microsoft.gamingapp", "microsoft.edge.gameassist",
}
_SHARED = re.compile(r"redistributable|\bruntime\b|\.net\b|framework|\bdriver\b|chipset|windows sdk|directx|\bsdk\b", re.IGNORECASE)


def _id(*parts: object) -> str:
    return hashlib.sha256("|".join(map(str, parts)).lower().encode()).hexdigest()[:16]


def _text(key: Any, name: str) -> str:
    try:
        value = winreg.QueryValueEx(key, name)[0]
    except OSError:
        return ""
    return os.path.expandvars(str(value)).strip() if value is not None else ""


def desktop_apps() -> list[dict[str, Any]]:
    """Apps in Windows' uninstall list that Settings would show."""
    if not IS_WINDOWS:
        return []
    found: dict[str, dict[str, Any]] = {}
    for root, view, scope in (
        (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY, "64"), (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY, "32"),
        (winreg.HKEY_CURRENT_USER, 0, "user"),
    ):
        try:
            parent = winreg.OpenKey(root, _UNINSTALL, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with parent:
            for index in range(winreg.QueryInfoKey(parent)[0]):
                try:
                    subkey = winreg.EnumKey(parent, index)
                    key = winreg.OpenKey(parent, subkey, 0, winreg.KEY_READ | view)
                except OSError:
                    continue
                with key:
                    name, command = _text(key, "DisplayName"), _text(key, "UninstallString")
                    if not name or not command or _text(key, "ParentKeyName") or "1" in (_text(key, "SystemComponent"), _text(key, "NoRemove")):
                        continue
                    size = _text(key, "EstimatedSize")
                    app_id = _id("desktop", scope, subkey)
                    found[app_id] = {
                        "id": app_id, "kind": "desktop", "name": name, "version": _text(key, "DisplayVersion"), "publisher": _text(key, "Publisher"),
                        "size_bytes": int(size) * 1024 if size.isdigit() else 0, "installed": _text(key, "InstallDate"),
                        "note": "Other apps may need this." if _SHARED.search(name) else "", "preinstalled": False, "locked_reason": "",
                        "_command": command, "_location": _text(key, "InstallLocation").strip('"'),
                    }
    return list(found.values())


def _read_package(full_name: str) -> dict[str, Any] | None:
    from .startup import resolve_resource

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{_PACKAGES}\\{full_name}") as key:
            folder, title = _text(key, "PackageRootFolder"), _text(key, "DisplayName")
        manifest = ET.parse(os.path.join(folder, "AppxManifest.xml")).getroot()
    except (OSError, ET.ParseError):
        return None
    tag = lambda node: node.tag.rpartition("}")[2]  # noqa: E731 - every schema version has its own namespace
    if any(tag(node) == "Framework" and (node.text or "").strip().lower() == "true" for node in manifest.iter()):
        return None
    # Only apps with a Start menu entry: codecs and background parts are not the user's to judge.
    if not any(tag(node) == "VisualElements" and node.get("AppListEntry", "default") != "none" for node in manifest.iter()):
        return None
    parts = full_name.split("_")
    identity = parts[0].lower()
    system = "\\windowsapps\\" not in folder.lower()
    return {
        "id": _id("store", full_name), "kind": "store", "name": resolve_resource(title, full_name) or parts[0], "version": parts[1] if len(parts) > 1 else "",
        "publisher": "", "size_bytes": 0, "installed": "", "note": "", "preinstalled": identity in _PREINSTALLED,
        "locked_reason": "Part of Windows." if system or identity in _KEEP_PACKAGES else "",
        "family": f"{parts[0]}_{parts[-1]}", "_package": full_name, "_location": folder,
    }


def packaged_apps() -> list[dict[str, Any]]:
    """Microsoft Store apps with a Start menu entry."""
    if not IS_WINDOWS:
        return []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _PACKAGES) as key:
            names = [winreg.EnumKey(key, index) for index in range(winreg.QueryInfoKey(key)[0])]
    except OSError:
        return []
    with ThreadPoolExecutor(8) as pool:
        return [app for app in pool.map(_read_package, names) if app]


def list_apps() -> list[dict[str, Any]]:
    """Everything that can be removed, largest first. Reads only."""
    apps = desktop_apps() + [app for app in packaged_apps() if app["locked_reason"] != "Part of Windows."]
    apps.sort(key=lambda app: (-app["size_bytes"], app["name"].lower()))
    return apps


def public(apps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{key: value for key, value in app.items() if not key.startswith("_")} for app in apps]


def split_uninstall_command(command: str) -> tuple[str, str]:
    """Split a registered uninstall command into (program, arguments)."""
    command = command.strip()
    if re.match(r'(?i)"?(?:[^"]*\\)?msiexec(?:\.exe)?"?\s', command):
        product = _GUID.search(command)
        # Many packages register /I, which opens "change or repair" instead of removing the app.
        return ("msiexec.exe", f"/X{product.group(0)}") if product else ("", "")
    if command.startswith('"'):
        program, _, arguments = command[1:].partition('"')
        return program, arguments.strip()
    # Unquoted paths may contain spaces: take the shortest prefix that is a real file.
    words = command.split(" ")
    for count in range(1, len(words) + 1):
        program = " ".join(words[:count])
        if os.path.isabs(program) and os.path.isfile(program):
            return program, " ".join(words[count:]).strip()
    return ("", "") if os.path.isabs(words[0]) else (words[0], " ".join(words[1:]).strip())


def _open_uninstaller(program: str, arguments: str) -> tuple[bool, str]:
    """Start the app's own uninstaller; Windows asks for permission when it needs it."""
    launch = ctypes.WinDLL("shell32", use_last_error=True).ShellExecuteW
    launch.restype = ctypes.c_ssize_t
    folder = os.path.dirname(program) or None
    code = launch(None, None, program, arguments or None, folder, 1)
    if code > 32:
        return True, ""
    return False, "You declined the Windows permission request." if ctypes.get_last_error() == 1223 else f"The uninstaller could not be started (code {code})."


# Where an app kept its data, noted before it is removed. Lives only as long as ReconSpace runs.
_PENDING: dict[str, dict[str, Any]] = {}


def _plain(name: str) -> str:
    """App name without version, edition or architecture: "Foo 2.1 (x64)" becomes "foo"."""
    name = re.sub(r"\([^)]*\)", " ", name)
    name = re.sub(r"(?i)\b(?:version\s*)?v?\d+(?:\.\d+)+\S*", " ", name)
    return re.sub(r"\s+", " ", name).strip(" -").lower()


def _data_folders(app: dict[str, Any], others: list[dict[str, Any]]) -> list[str]:
    """Folders named exactly after this app. A near match is never guessed at."""
    name, publisher = _plain(app["name"]), app["publisher"].strip()
    related = (_plain(other["name"]) for other in others)
    # "Python" and "Python Launcher" may share folders, so neither gets leftovers while the other is installed.
    if len(name) < 3 or name == publisher.lower() or any(o == name or o.startswith(name + " ") or name.startswith(o + " ") for o in related if o):
        return []
    roots = [os.environ.get(variable, "") for variable in ("LOCALAPPDATA", "APPDATA", "PROGRAMDATA")]
    candidates = [os.path.join(root, *parts) for root in roots if root for parts in ((name,), (publisher, name)) if all(parts)]
    candidates.append(os.path.join(roots[0], "Programs", name))
    location = app["_location"]
    if location and _plain(os.path.basename(os.path.normpath(location))) == name:
        candidates.append(location)
    unique = {os.path.normcase(os.path.abspath(path)): path for path in candidates if os.path.isdir(path)}
    return [os.path.realpath(path) if os.path.normcase(os.path.realpath(path)) == key else path for key, path in unique.items()]


def uninstall(app_id: str, confirm: bool = False) -> dict[str, Any]:
    """Remove one listed app."""
    if confirm is not True:
        return {"ok": False, "error": "Removing an app needs explicit confirmation."}
    if not IS_WINDOWS:
        return {"ok": False, "error": "Apps can be removed on Windows only."}
    apps = list_apps()
    app = next((a for a in apps if a["id"] == app_id), None)
    if app is None:
        return {"ok": False, "error": "That app is no longer installed. Refresh the list."}
    if app["locked_reason"] or app["_package" if app["kind"] == "store" else "_command"] == "":
        return {"ok": False, "error": app["locked_reason"] or "This app has no uninstaller."}

    if app["kind"] == "store":
        if not _PACKAGE_NAME.fullmatch(app["_package"]):
            return {"ok": False, "error": "Windows reports an unexpected package name, so nothing was removed."}
        from .windows_collectors import run_ai_cli_command  # the app's single shell=False process runner

        code, _, stderr = run_ai_cli_command([
            "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
            f"$ProgressPreference='SilentlyContinue'; Remove-AppxPackage -Package '{app['_package']}' -ErrorAction Stop",
        ], timeout=180)
        if code != 0:
            return {"ok": False, "error": stderr.strip().splitlines()[0] if stderr.strip() else "Windows could not remove this app."}
        return {"ok": True, "name": app["name"], "finished": True, "message": f"{app['name']} was removed."}

    program, arguments = split_uninstall_command(app["_command"])
    if not program:
        return {"ok": False, "error": "The uninstaller for this app is missing. Reinstall the app, then remove it."}
    _PENDING[app["id"]] = {"app": app, "folders": _data_folders(app, [a for a in apps if a is not app]), "started": time.time()}
    ok, error = _open_uninstaller(program, arguments)
    if not ok:
        _PENDING.pop(app["id"], None)
        return {"ok": False, "error": error}
    return {"ok": True, "name": app["name"], "finished": False, "message": f"Follow the steps in the {app['name']} uninstaller."}


def leftovers(app_id: str) -> dict[str, Any]:
    """After the uninstaller closes: is the app gone, and which of its folders remain?"""
    from .runner import is_system_protected_path, measure_path

    pending = _PENDING.get(app_id)
    if pending is None:
        return {"ok": False, "error": "Uninstall the app from here first."}
    if any(app["id"] == app_id for app in desktop_apps()):
        return {"ok": True, "name": pending["app"]["name"], "installed": True, "folders": []}
    folders = []
    for path in pending["folders"]:
        if os.path.isdir(path) and not is_system_protected_path(path):
            size, files, _ = measure_path(path)
            folders.append({"path": path, "size_bytes": size, "files": files})
    return {"ok": True, "name": pending["app"]["name"], "installed": False, "folders": folders}


def clean_leftovers(app_id: str, confirm: bool = False) -> dict[str, Any]:
    """Move the folders reported by ``leftovers`` to the Recycle Bin."""
    from .runner import execute_action_pipeline

    if confirm is not True:
        return {"ok": False, "error": "Removing leftovers needs explicit confirmation."}
    found = leftovers(app_id)
    if not found["ok"]:
        return found
    if found["installed"]:
        return {"ok": False, "error": f"{found['name']} is still installed, so its files were left alone."}
    if not found["folders"]:
        return {"ok": False, "error": "There is nothing left to remove."}
    result = execute_action_pipeline([folder["path"] for folder in found["folders"]], dry_run=False, confirm=True)
    return {"ok": True, "name": found["name"], "moved_bytes": result["total_freed_bytes"], "actions": result["actions"]}
