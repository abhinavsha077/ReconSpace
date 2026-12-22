"""Windows host helpers for the Smart Care modules.

Reads are registry/Win32 calls or a single short PowerShell query, so they
finish in about a second. Actions are explicit, user-started and reversible
where Windows allows it:

* Startup items are enabled/disabled through Windows' own StartupApproved
  keys, exactly like Task Manager's Startup tab, so nothing is deleted.
* Uninstall launches the application's own uninstaller in a visible window.
* App updates open a visible winget window so the user sees every prompt.
* Maintenance tasks that need administrator rights open an elevated, visible
  console, so Windows asks for consent (UAC) every time.
"""
from __future__ import annotations

import os
import re
import shlex
import struct
import subprocess
import time
from typing import Any

IS_WINDOWS = os.name == "nt"

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
APPROVED_RUN = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
APPROVED_RUN32 = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"
APPROVED_FOLDER = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
UNINSTALL_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
WINGET_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,127}$")


def _not_windows() -> dict[str, Any]:
    return {"ok": False, "applicable": False, "error": "Available on Windows only", "items": []}


def _approved_enabled(data: bytes | None) -> bool:
    # StartupApproved values: first byte 0x02/0x06 = enabled, 0x03/0x07 = disabled.
    if not data:
        return True
    return data[0] in (0x02, 0x06, 0x00)


def _disabled_blob() -> bytes:
    # 0x03 + 3 padding bytes + FILETIME of when it was disabled (what Task Manager writes).
    filetime = int((time.time() + 11644473600) * 10_000_000)
    return b"\x03\x00\x00\x00" + struct.pack("<Q", filetime)


def _enabled_blob() -> bytes:
    return b"\x02\x00\x00\x00" + b"\x00" * 8


def list_startup_items() -> dict[str, Any]:
    if not IS_WINDOWS:
        return _not_windows()
    import winreg

    items: list[dict[str, Any]] = []
    sources = [
        ("HKCU", winreg.HKEY_CURRENT_USER, RUN_KEY, APPROVED_RUN, 0, True),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, RUN_KEY, APPROVED_RUN, winreg.KEY_WOW64_64KEY, False),
        ("HKLM32", winreg.HKEY_LOCAL_MACHINE, RUN_KEY, APPROVED_RUN32, winreg.KEY_WOW64_32KEY, False),
    ]
    for scope, hive, key_path, approved_path, flag, user_scope in sources:
        approved: dict[str, bytes] = {}
        try:
            with winreg.OpenKey(hive, approved_path, 0, winreg.KEY_READ) as key:
                for i in range(winreg.QueryInfoKey(key)[1]):
                    name, value, _ = winreg.EnumValue(key, i)
                    if isinstance(value, (bytes, bytearray)):
                        approved[name.casefold()] = bytes(value)
        except OSError:
            pass
        try:
            with winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ | flag) as key:
                for i in range(winreg.QueryInfoKey(key)[1]):
                    name, value, _ = winreg.EnumValue(key, i)
                    items.append({
                        "id": f"reg:{scope}:{name}",
                        "name": name,
                        "command": str(value),
                        "source": f"{scope} Run",
                        "scope": "user" if user_scope else "machine",
                        "enabled": _approved_enabled(approved.get(name.casefold())),
                        "needs_admin": not user_scope,
                    })
        except OSError:
            continue
    for scope, env_name, sub in (("user", "APPDATA", r"Microsoft\Windows\Start Menu\Programs\Startup"),
                                 ("machine", "ProgramData", r"Microsoft\Windows\Start Menu\Programs\StartUp")):
        base = os.environ.get(env_name, "")
        folder = os.path.join(base, sub) if base else ""
        if not folder or not os.path.isdir(folder):
            continue
        hive = winreg.HKEY_CURRENT_USER if scope == "user" else winreg.HKEY_LOCAL_MACHINE
        approved = {}
        try:
            with winreg.OpenKey(hive, APPROVED_FOLDER, 0, winreg.KEY_READ) as key:
                for i in range(winreg.QueryInfoKey(key)[1]):
                    name, value, _ = winreg.EnumValue(key, i)
                    if isinstance(value, (bytes, bytearray)):
                        approved[name.casefold()] = bytes(value)
        except OSError:
            pass
        try:
            entries = list(os.scandir(folder))
        except OSError:
            entries = []
        for entry in entries:
            if entry.name.lower() == "desktop.ini":
                continue
            items.append({
                "id": f"folder:{scope}:{entry.name}",
                "name": os.path.splitext(entry.name)[0],
                "command": entry.path,
                "source": "Startup folder",
                "scope": scope,
                "enabled": _approved_enabled(approved.get(entry.name.casefold())),
                "needs_admin": scope == "machine",
            })
    items.sort(key=lambda x: (not x["enabled"], x["name"].casefold()))
    return {"ok": True, "items": items}


def set_startup_enabled(item_id: str, enabled: bool) -> dict[str, Any]:
    """Enable or disable a startup item the same way Task Manager does."""
    if not IS_WINDOWS:
        return _not_windows()
    import winreg

    known = {row["id"]: row for row in list_startup_items().get("items", [])}
    row = known.get(item_id)
    if row is None:
        return {"ok": False, "error": "Startup item not found. Run Smart Scan again."}
    kind, scope, name = item_id.split(":", 2)
    if kind == "reg":
        hive = winreg.HKEY_CURRENT_USER if scope == "HKCU" else winreg.HKEY_LOCAL_MACHINE
        approved_path = APPROVED_RUN32 if scope == "HKLM32" else APPROVED_RUN
    else:
        hive = winreg.HKEY_CURRENT_USER if scope == "user" else winreg.HKEY_LOCAL_MACHINE
        approved_path = APPROVED_FOLDER
    try:
        with winreg.CreateKeyEx(hive, approved_path, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, name, 0, winreg.REG_BINARY, _enabled_blob() if enabled else _disabled_blob())
    except PermissionError:
        return {"ok": False, "error": "Windows needs administrator rights to change this item. Start ReconSpace as administrator to change machine-wide startup items."}
    except OSError as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, "id": item_id, "enabled": enabled,
            "message": f"{row['name']} will {'start' if enabled else 'no longer start'} when you sign in."}


def _query_value(key, name: str, default: Any = "") -> Any:
    import winreg
    try:
        return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return default


def list_applications() -> dict[str, Any]:
    if not IS_WINDOWS:
        return _not_windows()
    import winreg

    apps: list[dict[str, Any]] = []
    seen: set[str] = set()
    roots = [
        ("HKLM64", winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
        ("HKLM32", winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
        ("HKCU", winreg.HKEY_CURRENT_USER, 0),
    ]
    for scope, hive, flag in roots:
        try:
            parent = winreg.OpenKey(hive, UNINSTALL_KEY, 0, winreg.KEY_READ | flag)
        except OSError:
            continue
        with parent:
            for i in range(winreg.QueryInfoKey(parent)[0]):
                try:
                    sub = winreg.EnumKey(parent, i)
                    with winreg.OpenKey(parent, sub, 0, winreg.KEY_READ | flag) as key:
                        name = str(_query_value(key, "DisplayName")).strip()
                        if not name or _query_value(key, "SystemComponent", 0) == 1 or _query_value(key, "ParentKeyName", ""):
                            continue
                        uninstall = str(_query_value(key, "UninstallString")).strip()
                        if not uninstall:
                            continue
                        dedupe = f"{name.casefold()}|{str(_query_value(key, 'DisplayVersion')).casefold()}"
                        if dedupe in seen:
                            continue
                        seen.add(dedupe)
                        size_kb = _query_value(key, "EstimatedSize", 0)
                        apps.append({
                            "id": f"{scope}:{sub}",
                            "name": name,
                            "version": str(_query_value(key, "DisplayVersion")).strip(),
                            "publisher": str(_query_value(key, "Publisher")).strip(),
                            "size_bytes": int(size_kb) * 1024 if isinstance(size_kb, int) and size_kb > 0 else 0,
                            "install_location": str(_query_value(key, "InstallLocation")).strip(),
                            "install_date": str(_query_value(key, "InstallDate")).strip(),
                            "scope": "user" if scope == "HKCU" else "machine",
                            "msi": bool(_query_value(key, "WindowsInstaller", 0)),
                        })
                except OSError:
                    continue
    apps.sort(key=lambda a: a["size_bytes"], reverse=True)
    return {"ok": True, "items": apps}


def _uninstall_command(app_id: str) -> tuple[str, str] | None:
    import winreg

    scope, _, sub = app_id.partition(":")
    hive, flag = {
        "HKLM64": (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
        "HKLM32": (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
        "HKCU": (winreg.HKEY_CURRENT_USER, 0),
    }.get(scope, (None, 0))
    if hive is None or not sub or "\\" in sub:
        return None
    try:
        with winreg.OpenKey(hive, UNINSTALL_KEY + "\\" + sub, 0, winreg.KEY_READ | flag) as key:
            name = str(_query_value(key, "DisplayName")).strip()
            command = str(_query_value(key, "UninstallString")).strip()
    except OSError:
        return None
    if not command:
        return None
    # MSI entries often register "/I{GUID}" (repair/modify); "/X" removes.
    command = re.sub(r"(?i)(msiexec(?:\.exe)?\"?\s+)/I(\{[0-9A-F\-]+\})", r"\1/X\2", command)
    return name, command


def uninstall_application(app_id: str) -> dict[str, Any]:
    """Start the app's own uninstaller in a visible window."""
    if not IS_WINDOWS:
        return _not_windows()
    found = _uninstall_command(app_id)
    if not found:
        return {"ok": False, "error": "Application not found. Run Smart Scan again."}
    name, command = found
    try:
        # The uninstall command line comes from the app's own Windows
        # registration. It runs in its own visible window, not hidden.
        subprocess.Popen(command, shell=False)
    except OSError as exc:
        return {"ok": False, "error": f"Could not start the uninstaller: {exc}"}
    return {"ok": True, "message": f"{name}'s uninstaller is open. Finish the steps in its window, then scan again to find leftovers."}


def defender_status() -> dict[str, Any]:
    if not IS_WINDOWS:
        return _not_windows()
    from .windows_collectors import _powershell_json

    script = ("Get-MpComputerStatus -ErrorAction Stop | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,"
              "AntivirusSignatureAge,AntivirusSignatureLastUpdated,QuickScanAge,QuickScanEndTime,FullScanAge | ConvertTo-Json -Compress")
    res = _powershell_json(script, "defender_status", timeout=30)
    if not res.ok or not isinstance(res.data, dict):
        return {"ok": False, "error": res.error or "Microsoft Defender status is unavailable (another antivirus may be active).", "protected": None, "summary": "Status unavailable"}
    d = res.data
    rt = bool(d.get("RealTimeProtectionEnabled"))
    av = bool(d.get("AntivirusEnabled"))
    sig_age = d.get("AntivirusSignatureAge")
    scan_age = d.get("QuickScanAge")
    protected = av and rt and (sig_age is None or int(sig_age) <= 7)
    problems = []
    if not av:
        problems.append("antivirus is off")
    if not rt:
        problems.append("real-time protection is off")
    if sig_age is not None and int(sig_age) > 7:
        problems.append(f"virus definitions are {sig_age} days old")
    summary = "Protected" if protected else "Needs attention: " + ", ".join(problems)
    return {"ok": True, "protected": protected, "summary": summary, "realtime": rt, "antivirus": av,
            "signature_age_days": sig_age, "quick_scan_age_days": scan_age, "raw": d}


def _mpcmdrun() -> str:
    base = os.environ.get("ProgramFiles", r"C:\Program Files")
    path = os.path.join(base, "Windows Defender", "MpCmdRun.exe")
    return path if os.path.isfile(path) else ""


def defender_action(kind: str) -> dict[str, Any]:
    if not IS_WINDOWS:
        return _not_windows()
    exe = _mpcmdrun()
    if not exe:
        return {"ok": False, "error": "Microsoft Defender command-line tool was not found. Another antivirus may be in use."}
    args = {"quick_scan": ["-Scan", "-ScanType", "1"], "full_scan": ["-Scan", "-ScanType", "2"], "update": ["-SignatureUpdate"]}.get(kind)
    if not args:
        return {"ok": False, "error": "Unknown Defender action"}
    try:
        subprocess.Popen([exe, *args], shell=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    label = {"quick_scan": "A Microsoft Defender quick scan", "full_scan": "A Microsoft Defender full scan", "update": "A virus definition update"}[kind]
    return {"ok": True, "message": f"{label} has started. Defender shows any threats it finds in Windows Security."}


def privacy_permissions() -> dict[str, Any]:
    if not IS_WINDOWS:
        return _not_windows()
    from .windows_collectors import collect_privacy_consent_store

    res = collect_privacy_consent_store()
    return {"ok": res.ok, "error": res.error, "data": res.data}


def memory_status() -> dict[str, Any]:
    if not IS_WINDOWS:
        return _not_windows()
    from .windows_collectors import collect_system_memory_status

    res = collect_system_memory_status()
    return {"ok": res.ok, "error": res.error, "data": res.data}


# Maintenance tasks (Performance). "admin" tasks open an elevated visible
# console so Windows asks for consent and the user sees the output.
MAINTENANCE_TASKS: dict[str, dict[str, Any]] = {
    "flush_dns": {
        "label": "Flush DNS cache", "admin": False, "minutes": 0,
        "description": "Clears saved website addresses. Fixes some sites that will not load after a network change.",
        "argv": ["ipconfig.exe", "/flushdns"],
    },
    "optimize_drives": {
        "label": "Optimize drives (TRIM)", "admin": True, "minutes": 2,
        "description": "Sends TRIM to SSDs and defragments hard disks on all drives, the same as Windows' Optimize Drives.",
        "ps": "defrag.exe /C /O /U /V",
    },
    "component_cleanup": {
        "label": "Clean up Windows component store", "admin": True, "minutes": 10,
        "description": "Removes superseded Windows Update components (DISM StartComponentCleanup). Can free several GB.",
        "ps": "dism.exe /Online /Cleanup-Image /StartComponentCleanup",
    },
    "system_file_check": {
        "label": "Repair system files (SFC)", "admin": True, "minutes": 15,
        "description": "Checks Windows system files and repairs damaged ones.",
        "ps": "sfc.exe /scannow",
    },
    "repair_image": {
        "label": "Repair Windows image (DISM)", "admin": True, "minutes": 20,
        "description": "Repairs the Windows image that SFC uses. Run it if SFC reports files it cannot fix.",
        "ps": "dism.exe /Online /Cleanup-Image /RestoreHealth",
    },
    "rebuild_search_index": {
        "label": "Restart Windows Search", "admin": True, "minutes": 1,
        "description": "Restarts the search service. Helps when Start menu search is slow or misses files.",
        "ps": "Restart-Service -Name WSearch -Force; Get-Service WSearch",
    },
    "reset_store_cache": {
        "label": "Reset Microsoft Store cache", "admin": False, "minutes": 1,
        "description": "Fixes Store downloads that are stuck. The Store opens when it finishes.",
        "argv": ["wsreset.exe"],
    },
}


def maintenance_tasks() -> dict[str, Any]:
    return {"ok": True, "applicable": IS_WINDOWS, "tasks": [
        {"id": key, "label": row["label"], "description": row["description"], "needs_admin": row["admin"], "minutes": row["minutes"]}
        for key, row in MAINTENANCE_TASKS.items()
    ]}


def _run_elevated_console(ps_command: str) -> tuple[bool, str]:
    import ctypes

    args = f'-NoLogo -NoProfile -NoExit -Command "{ps_command}; Write-Host; Write-Host \'Done. You can close this window.\'"'
    # ShellExecuteW with "runas" shows the Windows UAC consent prompt.
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", "powershell.exe", args, None, 1)
    if rc <= 32:
        return False, "Windows did not start the task (the administrator prompt may have been declined)."
    return True, ""


def run_maintenance(task_id: str) -> dict[str, Any]:
    if not IS_WINDOWS:
        return _not_windows()
    task = MAINTENANCE_TASKS.get(task_id)
    if task is None:
        return {"ok": False, "error": "Unknown maintenance task"}
    if task["admin"]:
        ok, err = _run_elevated_console(task["ps"])
        if not ok:
            return {"ok": False, "error": err}
        return {"ok": True, "message": f"{task['label']} is running in an administrator window. It takes about {task['minutes']} min."}
    try:
        proc = subprocess.run(task["argv"], capture_output=True, timeout=60, shell=False,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if task_id != "reset_store_cache" else 0)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    if proc.returncode != 0:
        return {"ok": False, "error": f"{task['label']} failed (exit code {proc.returncode})."}
    return {"ok": True, "message": f"{task['label']}: done."}


def check_app_updates() -> dict[str, Any]:
    """List apps with updates available through winget (on demand; uses the network)."""
    if not IS_WINDOWS:
        return _not_windows()
    from .windows_collectors import collect_winget_catalog_correlation

    res = collect_winget_catalog_correlation()
    if not res.ok:
        return {"ok": False, "error": res.error or "winget is unavailable", "items": []}
    data = res.data if isinstance(res.data, dict) else {}
    rows = data.get("upgrades") or []
    items = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        pkg = str(row.get("id") or row.get("package_id") or "")
        available = str(row.get("available") or row.get("available_version") or "")
        if not pkg or not available or not WINGET_ID.match(pkg):
            continue
        items.append({"id": pkg, "name": row.get("name") or pkg, "version": row.get("version") or row.get("installed_version") or "", "available": available})
    return {"ok": True, "items": items}


def update_app(package_id: str) -> dict[str, Any]:
    if not IS_WINDOWS:
        return _not_windows()
    if not WINGET_ID.match(package_id or ""):
        return {"ok": False, "error": "Invalid package id"}
    try:
        # Visible console: winget shows the publisher's terms and progress to the user.
        subprocess.Popen(["winget.exe", "upgrade", "--id", package_id, "--exact"], shell=False,
                         creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0))
    except OSError as exc:
        return {"ok": False, "error": f"Could not start winget: {exc}"}
    return {"ok": True, "message": f"The update for {package_id} is running in a winget window."}


def open_settings_page(page: str) -> dict[str, Any]:
    """Open a fixed Windows Settings page (used for steps only Windows can do)."""
    pages = {
        "storage": "ms-settings:storagesense",
        "temp_files": "ms-settings:storagepolicies",
        "privacy_camera": "ms-settings:privacy-webcam",
        "privacy_microphone": "ms-settings:privacy-microphone",
        "privacy_location": "ms-settings:privacy-location",
        "startup_apps": "ms-settings:startupapps",
        "windows_security": "windowsdefender:",
        "apps": "ms-settings:appsfeatures",
    }
    uri = pages.get(page)
    if not uri:
        return {"ok": False, "error": "Unknown settings page"}
    if not IS_WINDOWS:
        return _not_windows()
    try:
        os.startfile(uri)  # type: ignore[attr-defined]
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "message": "Windows Settings is open."}


def split_command(command: str) -> list[str]:
    """Best-effort split of a Windows command line (used only for display)."""
    try:
        return shlex.split(command, posix=False)
    except ValueError:
        return [command]
