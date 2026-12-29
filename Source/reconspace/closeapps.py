"""Ask open apps to close, so their caches can be cleaned.

This does what the X button of a window does, so an app can still ask to save work. A program is never ended by
force: one that stays open, or goes on in the notification area, is reported and its files are left alone.
"""

from __future__ import annotations

import ctypes
import os
import time
from ctypes import wintypes
from typing import Any

from . import coverage
from .runner import APP_PROCESS_LOCK_MAP, running_processes

IS_WINDOWS = os.name == "nt"
_WM_CLOSE = 0x0010
_WAIT_SECONDS = 12.0


def known_programs() -> frozenset[str]:
    """Only apps whose caches ReconSpace cleans can be asked to close."""
    return frozenset(coverage.program_names()) | {name for names in APP_PROCESS_LOCK_MAP.values() for name in names}


def _session(kernel32: Any, pid: int) -> int | None:
    session = wintypes.DWORD()
    return session.value if kernel32.ProcessIdToSessionId(pid, ctypes.byref(session)) else None


def _own_processes(names: set[str]) -> dict[int, str]:
    """Processes with these names in this sign-in, not those of another person on the PC."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    own = _session(kernel32, os.getpid())
    return {pid: name for pid, name in running_processes() if name in names and pid != os.getpid() and _session(kernel32, pid) == own}


def _ask_to_close(pids: set[int]) -> int:
    """Send a normal close request to every visible window of these processes."""
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [callback_type, wintypes.LPARAM]
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    asked = 0

    def visit(window: int, _: int) -> bool:
        nonlocal asked
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(window, ctypes.byref(pid))
        if pid.value in pids and user32.IsWindowVisible(window):
            asked += bool(user32.PostMessageW(window, _WM_CLOSE, 0, 0))
        return True

    user32.EnumWindows(callback_type(visit), 0)
    return asked


def close(names: list[str], confirm: bool = False, wait: float = _WAIT_SECONDS) -> dict[str, Any]:
    """Ask the named programs to close and wait a moment for them."""
    if confirm is not True:
        return {"ok": False, "error": "Closing apps needs explicit confirmation."}
    if not IS_WINDOWS:
        return {"ok": False, "error": "Apps can be closed on Windows only."}
    wanted = {name.lower() for name in names}
    if not wanted or not wanted <= known_programs():
        return {"ok": False, "error": "That app cannot be closed from here."}
    processes = _own_processes(wanted)
    if processes:
        _ask_to_close(set(processes))
    deadline = time.monotonic() + wait
    open_now = set(processes.values())
    while open_now and time.monotonic() < deadline:
        time.sleep(0.25)
        open_now = set(_own_processes(wanted).values())
    return {
        "ok": True, "closed": sorted(coverage.program_name(name) for name in wanted - open_now),
        "still_open": sorted(coverage.program_name(name) for name in open_now),
    }
