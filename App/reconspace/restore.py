"""Put a cleanup back from the Recycle Bin.

Windows stores each recycled item as two files: ``$I…`` holds the original place and time, ``$R…`` holds the
item itself. Putting one back moves ``$R…`` to its original place and removes ``$I…``, as Restore in
the Recycle Bin does. An item is never put on top of something that is there now.
"""

from __future__ import annotations

import ctypes
import os
import struct
import time
from ctypes import wintypes
from typing import Any

from . import history
from .runner import IS_WINDOWS, _is_link

_EPOCH = 11_644_473_600  # seconds between 1601, where Windows starts counting, and 1970
_CLOCK_SLACK = 5.0


def parse_info(data: bytes) -> tuple[str, int, float] | None:
    """(original path, size, time deleted) from the contents of a ``$I`` file."""
    if len(data) < 28:
        return None
    version, size, stamp = struct.unpack_from("<qqQ", data)
    if version == 1:  # Windows 8.1 and older: a fixed 260-character field
        raw = data[24:24 + 520]
    elif version == 2:
        length = struct.unpack_from("<I", data, 24)[0]
        raw = data[28:28 + length * 2]
        if length > 32768 or len(raw) != length * 2:
            return None
    else:
        return None
    path = raw.decode("utf-16-le", "replace").split("\0", 1)[0]
    return (path, size, stamp / 10_000_000 - _EPOCH) if path else None


def _user_sid() -> str:
    """This account's Recycle Bin folder name, such as S-1-5-21-…"""
    advapi32, kernel32 = ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    token, needed = wintypes.HANDLE(), wintypes.DWORD()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x8, ctypes.byref(token)):  # TOKEN_QUERY
        return ""
    try:
        buffer = ctypes.create_string_buffer(256)
        if not advapi32.GetTokenInformation(token, 1, buffer, len(buffer), ctypes.byref(needed)):  # TokenUser
            return ""
        sid, text = ctypes.c_void_p.from_buffer(buffer).value, ctypes.c_void_p()
        if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            return ""
        try:
            return ctypes.wstring_at(text.value)
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.CloseHandle(token)


def bin_folders(paths: list[str]) -> list[str]:
    """This account's Recycle Bin folder on each drive the paths came from."""
    if not IS_WINDOWS:
        return []
    sid = _user_sid()
    drives = {os.path.splitdrive(path)[0].upper() for path in paths}
    return [folder for drive in sorted(drives) if sid and len(drive) == 2 and os.path.isdir(folder := f"{drive}\\$Recycle.Bin\\{sid}")]


def _norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


def find(folders: list[str], wanted: set[str], after: float, before: float) -> dict[str, tuple[str, str]]:
    """Recycled items that this cleanup moved: normalised original path -> (info file, item)."""
    found: dict[str, tuple[float, str, str]] = {}
    for folder in folders:
        try:
            names = [name for name in os.listdir(folder) if name[:2].upper() == "$I"]
        except OSError:
            continue
        for name in names:
            info, item = os.path.join(folder, name), os.path.join(folder, "$R" + name[2:])
            try:
                with open(info, "rb") as handle:
                    parsed = parse_info(handle.read(66_000))
            except OSError:
                continue
            if parsed is None or not after <= parsed[2] <= before:
                continue
            key = _norm(parsed[0])
            if key in wanted and os.path.lexists(item) and parsed[2] >= found.get(key, (0.0,))[0]:
                found[key] = parsed[2], info, item
    return {key: (info, item) for key, (_, info, item) in found.items()}


def _through_link(path: str) -> bool:
    """A folder on the way that is now a link would send the item somewhere else."""
    parent = os.path.dirname(path)
    while parent != os.path.dirname(parent):
        if os.path.lexists(parent) and _is_link(parent):
            return True
        parent = os.path.dirname(parent)
    return False


def _put_back(original: str, info: str, item: str) -> str:
    """Move one item back. Returns '' or why it stayed."""
    if os.path.lexists(original):
        return "Something is already there, so this stayed in the Recycle Bin."
    if _through_link(original):
        return "Its folder is now a link to another place, so this stayed in the Recycle Bin."
    try:
        os.makedirs(os.path.dirname(original), exist_ok=True)
        os.rename(item, original)  # on Windows this refuses to replace anything
    except OSError as exc:
        return f"Windows refused to move it: {exc.strerror or exc}"
    try:
        os.remove(info)
    except OSError:
        pass  # Windows skips an entry whose item is gone
    return ""


def restore(entry_id: str, confirm: bool = False) -> dict[str, Any]:
    """Put back everything one cleanup moved, as far as it is still in the Recycle Bin."""
    if confirm is not True:
        return {"ok": False, "error": "Putting files back needs explicit confirmation."}
    receipt = history.receipt(entry_id)
    if receipt is None:
        return {"ok": False, "error": "There is no record of what this cleanup moved."}
    items = [(str(path), int(size)) for path, size in receipt["items"]]
    found = find(bin_folders([path for path, _ in items]), {_norm(path) for path, _ in items}, receipt["started"] - _CLOCK_SLACK, receipt["finished"] + _CLOCK_SLACK)
    rows, left, restored = [], [], 0
    # Folders first, so a file that belongs in one finds it.
    for path, size in sorted(items, key=lambda item: item[0].count(os.sep)):
        if _norm(path) in found:
            problem = _put_back(path, *found[_norm(path)])
            if problem:
                left.append([path, size])
        else:
            problem = "No longer in the Recycle Bin."
        restored += 0 if problem else size
        rows.append({"path": path, "size_bytes": size, "ok": not problem, "detail": problem})
    count = sum(row["ok"] for row in rows)
    try:
        # What stayed behind can be tried again later; the rest is done.
        history.save_receipt(entry_id, {**receipt, "items": left}) if left else history.drop_receipt(entry_id)
    except OSError:
        pass
    if count:
        _refresh_desktop()
        history.record("restore", f"Put back {count:,} item{'' if count == 1 else 's'} from the Recycle Bin")
    return {"ok": True, "restored": count, "restored_bytes": restored, "total": len(rows), "items": rows, "time": time.time()}


def _refresh_desktop() -> None:
    """Tell Explorer the Recycle Bin changed."""
    if IS_WINDOWS:
        ctypes.windll.shell32.SHUpdateRecycleBinIcon()
