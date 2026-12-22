"""ReconSpace CleanMyMac-Style Maintenance & Speed Engine for Windows.

Provides native memory working set trimming, instant DNS resolver cache flush,
Windows Search service restart guidance, and DISM/SFC health verification.
"""

from __future__ import annotations

import os
import sys
from typing import Any

IS_WINDOWS = sys.platform == "win32"

if IS_WINDOWS:
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.windll.kernel32
    psapi = ctypes.windll.psapi
    dnsapi = ctypes.windll.dnsapi

    k32.GetCurrentProcess.restype = wintypes.HANDLE
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    psapi.EmptyWorkingSet.argtypes = [wintypes.HANDLE]
    psapi.EmptyWorkingSet.restype = wintypes.BOOL

    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", wintypes.DWORD),
            ("dwMemoryLoad", wintypes.DWORD),
            ("ullTotalPhys", ctypes.c_uint64),
            ("ullAvailPhys", ctypes.c_uint64),
            ("ullTotalPageFile", ctypes.c_uint64),
            ("ullAvailPageFile", ctypes.c_uint64),
            ("ullTotalVirtual", ctypes.c_uint64),
            ("ullAvailVirtual", ctypes.c_uint64),
            ("ullAvailExtendedVirtual", ctypes.c_uint64),
        ]
else:
    k32 = None  # type: ignore
    psapi = None  # type: ignore
    dnsapi = None  # type: ignore
    MEMORYSTATUSEX = None  # type: ignore


def get_ram_info() -> dict[str, Any]:
    """Retrieve current physical RAM statistics."""
    if not IS_WINDOWS or not k32:
        return {
            "supported": False,
            "total_bytes": 0,
            "available_bytes": 0,
            "used_bytes": 0,
            "load_percent": 0,
        }

    m = MEMORYSTATUSEX()
    m.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    k32.GlobalMemoryStatusEx(ctypes.byref(m))

    total = int(m.ullTotalPhys)
    avail = int(m.ullAvailPhys)
    used = max(0, total - avail)

    return {
        "supported": True,
        "total_bytes": total,
        "available_bytes": avail,
        "used_bytes": used,
        "load_percent": int(m.dwMemoryLoad),
    }


def purge_standby_ram() -> tuple[bool, int, str]:
    """Trim working sets of user-accessible processes via EmptyWorkingSet.

    Returns (ok, bytes_freed, status_message).
    """
    if not IS_WINDOWS or not k32 or not psapi:
        return False, 0, "Memory optimization requires Windows."

    mem_before = get_ram_info()
    avail_before = mem_before["available_bytes"]

    pids = (wintypes.DWORD * 2048)()
    cb_needed = wintypes.DWORD()
    if not psapi.EnumProcesses(ctypes.byref(pids), ctypes.sizeof(pids), ctypes.byref(cb_needed)):
        return False, 0, "Failed to enumerate running processes."

    count = cb_needed.value // ctypes.sizeof(wintypes.DWORD)
    trimmed_count = 0

    # 0x0400 = PROCESS_QUERY_INFORMATION, 0x0100 = PROCESS_SET_QUOTA
    access = 0x0400 | 0x0100

    for i in range(count):
        pid = pids[i]
        if pid in (0, 4):  # System Idle and System
            continue
        h_proc = k32.OpenProcess(access, False, pid)
        if h_proc:
            try:
                if psapi.EmptyWorkingSet(h_proc):
                    trimmed_count += 1
            finally:
                k32.CloseHandle(h_proc)

    mem_after = get_ram_info()
    avail_after = mem_after["available_bytes"]
    freed = max(0, avail_after - avail_before)

    freed_mb = freed // (1024 * 1024)
    msg = (
        f"Trimmed working sets across {trimmed_count} active processes. "
        f"About {freed_mb:,} MB became available; memory use is now {mem_after['load_percent']}%. Apps reload what they need, so this helps most before starting something heavy."
    )
    return True, freed, msg


def flush_dns() -> tuple[bool, str]:
    """Flush Windows DNS Resolver Cache natively using dnsapi.dll."""
    if not IS_WINDOWS or not dnsapi:
        return False, "DNS flush is supported on Windows only."

    try:
        res = dnsapi.DnsFlushResolverCache()
        if res:
            return True, "Successfully flushed Windows DNS Resolver Cache."
        return False, "DnsFlushResolverCache returned error code."
    except Exception as exc:
        return False, f"Failed to execute DNS flush: {exc}"


def _is_admin() -> bool:
    from .actions.safety import is_user_admin

    return is_user_admin()


def _run_admin_command(command: list[str], timeout: int) -> tuple[bool, str]:
    """Run one fixed maintenance command that needs administrator rights."""
    if not IS_WINDOWS:
        return False, "This task is supported on Windows only."
    if not _is_admin():
        return False, "This task needs administrator rights. Restart ReconSpace as administrator and try again."
    from .windows_collectors import run_ai_cli_command  # the app's single shell=False process runner

    code, stdout, stderr = run_ai_cli_command(command, timeout=timeout)
    return code == 0, (stderr or stdout).strip()


def restart_search_indexer() -> tuple[bool, str]:
    """Restart the Windows Search service."""
    ok, detail = _run_admin_command(
        ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "Restart-Service -Name WSearch -Force -ErrorAction Stop"], 90,
    )
    return (True, "Windows Search restarted.") if ok else (False, detail or "Windows Search could not be restarted.")


def optimize_system_drive() -> tuple[bool, str]:
    """Send TRIM to the system SSD. Hard disks are left to Windows' own weekly schedule."""
    from .storage_media import is_mechanical

    letter = os.environ.get("SystemDrive", "C:")[:1]
    if IS_WINDOWS and is_mechanical(f"{letter}:\\"):
        return False, f"{letter}: is a hard disk, which does not use TRIM. Windows defragments it on its own schedule."
    ok, detail = _run_admin_command(
        ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", f"Optimize-Volume -DriveLetter {letter} -ReTrim -ErrorAction Stop"], 600,
    )
    return (True, f"TRIM finished on {letter}:.") if ok else (False, detail or f"TRIM could not run on {letter}:.")


def get_maintenance_recipes() -> list[dict[str, Any]]:
    """Return guided commands for administrator health repairs (SFC, DISM)."""
    return [
        {
            "id": "sfc_scannow",
            "title": "System File Checker (SFC)",
            "description": "Scans integrity of all protected system files and replaces corrupted files with cached copies.",
            "command": "sfc /scannow",
            "type": "cmd_admin",
        },
        {
            "id": "dism_restorehealth",
            "title": "DISM Component Store Repair",
            "description": "Repairs Windows Component Store corruption using Windows Update as a source.",
            "command": "DISM.exe /Online /Cleanup-image /Restorehealth",
            "type": "cmd_admin",
        },
        {
            # Without /ResetBase, which would make installed updates impossible to uninstall.
            "id": "dism_component_cleanup",
            "title": "DISM StartComponentCleanup",
            "description": "Cleans up superseded components and reduces the size of the WinSxS directory.",
            "command": "DISM.exe /Online /Cleanup-Image /StartComponentCleanup",
            "type": "cmd_admin",
        },
    ]


def get_all_maintenance_status() -> dict[str, Any]:
    """Summarize overall system maintenance state and available quick tasks."""
    return {
        "ram": get_ram_info(),
        "tasks": [
            {
                "id": "purge_ram",
                "name": "Free Up Idle RAM",
                "description": "Trim process working-sets to relieve physical memory pressure.",
                "action": "run_now",
            },
            {
                "id": "flush_dns",
                "name": "Flush DNS Resolver Cache",
                "description": "Clear stale DNS lookups and resolve connection glitches.",
                "action": "run_now",
            },
            {
                "id": "restart_explorer",
                "name": "Restart Explorer Shell",
                "description": "Purge icon cache and reload Windows taskbar/desktop shell.",
                "action": "run_now",
            },
            {
                "id": "restart_search",
                "name": "Restart Windows Search",
                "description": "Fix hung or sluggish Start menu and folder search indexing. Needs administrator rights.",
                "action": "run_now",
            },
            {
                "id": "optimize_disk",
                "name": "TRIM the System SSD",
                "description": "Tells the SSD which blocks are free so writes stay fast. Needs administrator rights.",
                "action": "run_now",
            },
        ],
        "recipes": get_maintenance_recipes(),
    }



def restart_explorer_shell() -> tuple[bool, str]:
    """Restart the taskbar and desktop. Open folder windows close."""
    if not IS_WINDOWS:
        return False, "Explorer shell restart is supported on Windows only."
    import time

    from .runner import running_process_names
    from .windows_collectors import run_ai_cli_command, start_detached

    run_ai_cli_command(["taskkill.exe", "/F", "/IM", "explorer.exe"], timeout=15)
    # Windows normally restarts the shell itself; starting a second copy would open a folder window.
    for _ in range(10):
        time.sleep(0.5)
        if "explorer.exe" in running_process_names():
            return True, "Explorer restarted."
    try:
        start_detached(["explorer.exe"])
    except OSError as exc:
        return False, f"Explorer did not come back ({exc}). Press Ctrl+Shift+Esc, then run explorer.exe."
    return True, "Explorer restarted."


def run_maintenance_task(task_id: str) -> tuple[bool, str]:
    """Execute an in-app maintenance action directly."""
    tid = (task_id or "").strip().lower()
    if tid in ("purge_ram", "free_ram", "ram"):
        ok, _, message = purge_standby_ram()
        return ok, message
    tasks = {
        "flush_dns": flush_dns, "dns": flush_dns,
        "restart_explorer": restart_explorer_shell, "explorer_restart": restart_explorer_shell, "explorer": restart_explorer_shell,
        "restart_search": restart_search_indexer, "search": restart_search_indexer,
        "optimize_disk": optimize_system_drive, "trim": optimize_system_drive, "ssd_trim": optimize_system_drive,
    }
    if tid in tasks:
        return tasks[tid]()
    return False, f"Unknown maintenance task: {task_id}"
