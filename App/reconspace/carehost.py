"""Windows features Smart Care shows or starts: Defender, app permissions, winget and Settings pages."""

from __future__ import annotations

import os
import re
from typing import Any

from .windows_collectors import (
    _powershell_json,
    collect_privacy_consent_store,
    collect_winget_catalog_correlation,
    start_detached,
)

IS_WINDOWS = os.name == "nt"
_WINGET_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+\-]{0,127}")
_DEFENDER_COMMANDS = {
    "quick_scan": (["-Scan", "-ScanType", "1"], "A Defender quick scan has started. Windows Security shows anything it finds."),
    "update": (["-SignatureUpdate"], "Defender is updating its virus definitions."),
}
_SETTINGS = {
    "temp_files": "ms-settings:storagesense",
    "camera": "ms-settings:privacy-webcam",
    "microphone": "ms-settings:privacy-microphone",
    "location": "ms-settings:privacy-location",
    "windows_security": "windowsdefender:",
}


def defender_status() -> dict[str, Any]:
    result = _powershell_json(
        "Get-MpComputerStatus -ErrorAction Stop | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge,QuickScanAge | ConvertTo-Json -Compress",
        "defender_status", timeout=30,
    )
    if not result.ok or not isinstance(result.data, dict):
        return {"ok": False, "protected": None, "summary": "Defender status is unavailable. Another antivirus may be active."}
    data = result.data
    age = data.get("AntivirusSignatureAge")
    problems = []
    if not data.get("AntivirusEnabled"):
        problems.append("antivirus is off")
    if not data.get("RealTimeProtectionEnabled"):
        problems.append("real-time protection is off")
    if isinstance(age, int) and age > 7:
        problems.append(f"virus definitions are {age} days old")
    scan_age = data.get("QuickScanAge")
    return {
        "ok": True, "protected": not problems, "summary": "Needs attention: " + ", ".join(problems) if problems else "Defender is on and up to date",
        "definitions_age_days": age,
        # Windows reports the largest 32-bit number when no scan has ever run.
        "quick_scan_age_days": scan_age if isinstance(scan_age, int) and scan_age < 100_000 else None,
    }


def defender_action(kind: str) -> dict[str, Any]:
    if kind not in _DEFENDER_COMMANDS:
        return {"ok": False, "error": "Unknown Defender action."}
    program = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Windows Defender", "MpCmdRun.exe")
    if not os.path.isfile(program):
        return {"ok": False, "error": "Microsoft Defender was not found. Another antivirus may be in use."}
    arguments, message = _DEFENDER_COMMANDS[kind]
    start_detached([program, *arguments], console="hidden")
    return {"ok": True, "message": message}


def privacy_permissions() -> dict[str, Any]:
    result = collect_privacy_consent_store()
    return result.data if result.ok and isinstance(result.data, dict) else {}


def app_updates() -> dict[str, Any]:
    """Apps winget can update. Uses the network."""
    result = collect_winget_catalog_correlation()
    if not result.ok or not isinstance(result.data, dict):
        return {"ok": False, "error": result.error or "winget is not available on this PC."}
    items = []
    for row in result.data.get("upgrades") or []:
        package = str(row.get("id") or row.get("package_id") or "")
        available = str(row.get("available") or row.get("available_version") or "")
        if available and _WINGET_ID.fullmatch(package):
            items.append({"id": package, "name": row.get("name") or package, "version": row.get("version") or row.get("installed_version") or "", "available": available})
    return {"ok": True, "items": items}


def update_app(package: str) -> dict[str, Any]:
    """Update one app in a visible winget window, where its publisher's prompts appear."""
    if not IS_WINDOWS or not _WINGET_ID.fullmatch(package):
        return {"ok": False, "error": "That app cannot be updated from here."}
    start_detached(["winget.exe", "upgrade", "--id", package, "--exact"], console="new")
    return {"ok": True, "message": f"{package} is updating in its own window."}


def open_settings(page: str) -> dict[str, Any]:
    if not IS_WINDOWS or page not in _SETTINGS:
        return {"ok": False, "error": "That Settings page is not available."}
    os.startfile(_SETTINGS[page])  # type: ignore[attr-defined]
    return {"ok": True, "message": "Windows Settings is open."}
