"""Shortcuts whose program or file is gone. Reads only.

The rules for what counts as broken follow Kudu (see ``data/KUDU-LICENSE.txt``): anything that cannot be
checked for certain is left alone. Shortcut files are read here directly ([MS-SHLLINK]), without
starting PowerShell.
"""

from __future__ import annotations

import ctypes
import ntpath
import os
import re
import stat as statmod
import struct
from typing import Any, Callable, Iterator

IS_WINDOWS = os.name == "nt"
_HEADER = b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
_HAS_IDLIST, _HAS_LINKINFO, _HAS_STRINGS, _UNICODE = 0x1, 0x2, (0x4, 0x8, 0x10, 0x20, 0x40), 0x80
_MAX_SIZE = 1024 * 1024
_MAX_ENTRIES = 50_000  # a Desktop can hold whole projects
_SKIP_ATTRIBUTES = 0x400 | 0x1000 | 0x40000 | 0x400000
# Windows' own shortcuts, and programs that move with every update.
_SYSTEM_FOLDERS = re.compile(r"(?i)\\(?:System Tools|Administrative Tools|Accessibility|Windows PowerShell|Windows System|Windows Accessories)\\")
_SYSTEM_TARGETS = re.compile(r"(?i)\\(?:Windows|WindowsApps)\\")
_DRIVE_PATH = re.compile(r"[A-Za-z]:\\")


def _text(data: bytes, start: int, wide: bool) -> str:
    if start <= 0 or start >= len(data):
        return ""
    if wide:
        end = start
        while end + 1 < len(data) and data[end:end + 2] != b"\0\0":
            end += 2
        return data[start:end].decode("utf-16-le", "replace")
    return data[start:data.find(b"\0", start) if b"\0" in data[start:] else len(data)].decode("mbcs" if IS_WINDOWS else "cp1252", "replace")


def parse(data: bytes) -> dict[str, Any] | None:
    """The target stored in a .lnk file, or None when this is not a shortcut to a plain local path.

    ``variable`` is the same target written with variables, such as ``%ProgramFiles%\\App\\app.exe``.
    """
    if len(data) < 76 or data[:20] != _HEADER:
        return None
    flags, at = struct.unpack_from("<I", data, 20)[0], 76
    target = variable = ""
    try:
        if flags & _HAS_IDLIST:
            at += 2 + struct.unpack_from("<H", data, at)[0]
        if flags & _HAS_LINKINFO:
            size, header, info_flags, _, base, _, suffix = struct.unpack_from("<7I", data, at)
            info = data[at:at + size]
            if info_flags & 1:  # the target is on a drive, not only on a network share
                if header >= 0x24:
                    base_wide, suffix_wide = struct.unpack_from("<2I", info, 28)
                    target = _text(info, base_wide, True) + _text(info, suffix_wide, True)
                target = target or _text(info, base, False) + _text(info, suffix, False)
            at += size
        for flag in _HAS_STRINGS:
            if flags & flag:
                at += 2 + struct.unpack_from("<H", data, at)[0] * (2 if flags & _UNICODE else 1)
        while at + 8 <= len(data):
            size, signature = struct.unpack_from("<2I", data, at)
            if size < 8:
                break
            if signature == 0xA0000006:
                return None  # an installer shortcut: Windows Installer looks its program up
            if signature == 0xA0000001:
                variable = _text(data[at:at + size], 268, True)
            at += size
    except struct.error:
        return None
    return {"target": target, "variable": variable} if target or variable else None


def _state(path: str) -> str:
    """present, missing or unknown. Only a clear "not found" counts as missing."""
    try:
        os.stat(path)
        return "present"
    except FileNotFoundError:
        return "missing"
    except NotADirectoryError:
        return "missing"
    except (OSError, ValueError):
        return "unknown"


def _fixed_drive(root: str) -> bool:
    # A USB stick or network drive that is not connected says nothing about the shortcut.
    return not IS_WINDOWS or ctypes.windll.kernel32.GetDriveTypeW(root) == 3


def _alternates(target: str) -> list[str]:
    """Windows opens a program from the other Program Files folder when it is not in the first."""
    for one, other in (("Program Files (x86)", "Program Files"), ("Program Files", "Program Files (x86)")):
        match = re.match(rf"(?i)([a-z]:\\){re.escape(one)}\\", target)
        if match:
            return [f"{match.group(1)}{other}\\{target[match.end():]}"]
    return []


def is_broken(
    path: str, link: dict[str, Any] | None, state: Callable[[str], str] = _state, fixed: Callable[[str], bool] = _fixed_drive,
) -> bool:
    if link is None or _SYSTEM_FOLDERS.search(path):
        return False
    targets = [link["target"], os.path.expandvars(link["variable"])]
    targets = [ntpath.normpath(target) for target in targets if target]
    # A target that is not a plain path on a drive cannot be checked, so neither can the shortcut.
    if not targets or not all(_DRIVE_PATH.match(target) for target in targets) or any(_SYSTEM_TARGETS.search(target) for target in targets):
        return False
    for target in dict.fromkeys(targets):
        root = target[:3]
        if not fixed(root) or state(root) != "present":
            return False
        if any(state(candidate) != "missing" for candidate in (target, *_alternates(target))):
            return False
    return True


def folders(admin: bool) -> list[str]:
    """Where people see shortcuts. The ones shared by every user need administrator rights."""
    from .runner import redirected_shell_folders

    env = os.environ.get
    found = []
    if env("USERPROFILE"):
        found.append(os.path.join(env("USERPROFILE", ""), "Desktop"))
    found += [folder for folder in redirected_shell_folders() if ntpath.basename(folder).lower() == "desktop"]
    if env("APPDATA"):
        found += [os.path.join(env("APPDATA", ""), "Microsoft", *parts) for parts in (
            ("Windows", "Start Menu", "Programs"), ("Internet Explorer", "Quick Launch"),
        )]
    if admin:
        if env("ProgramData"):
            found.append(os.path.join(env("ProgramData", ""), "Microsoft", "Windows", "Start Menu", "Programs"))
        if env("PUBLIC"):
            found.append(os.path.join(env("PUBLIC", ""), "Desktop"))
    unique = {os.path.normcase(os.path.abspath(folder)): folder for folder in found}
    return [folder for folder in unique.values() if os.path.isdir(folder)]


def _links(folder: str, cancel: Callable[[], bool] | None) -> Iterator[tuple[str, os.stat_result]]:
    stack, seen = [folder], 0
    while stack and seen < _MAX_ENTRIES and not (cancel and cancel()):
        try:
            with os.scandir(stack.pop(0)) as entries:
                for entry in entries:
                    seen += 1
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if statmod.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & _SKIP_ATTRIBUTES:
                        continue
                    if statmod.S_ISDIR(st.st_mode):
                        stack.append(entry.path)
                    elif entry.name.lower().endswith(".lnk") and st.st_size <= _MAX_SIZE:
                        yield entry.path, st
        except OSError:
            continue


def read(path: str) -> dict[str, Any] | None:
    try:
        with open(path, "rb") as handle:
            return parse(handle.read(_MAX_SIZE))
    except OSError:
        return None


def broken(admin: bool, cancel: Callable[[], bool] | None = None) -> list[dict[str, Any]]:
    found = []
    states: dict[str, str] = {}

    def state(path: str) -> str:
        if path not in states:
            states[path] = _state(path)
        return states[path]

    for folder in folders(admin):
        for path, st in _links(folder, cancel):
            link = read(path)
            if is_broken(path, link, state):
                found.append({"path": path, "size_bytes": st.st_size, "modified_ts": st.st_mtime, "target": link["target"] or link["variable"]})
    return found
