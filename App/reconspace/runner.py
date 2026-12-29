"""Reversible cleanup executor.

Everything here moves files to the Windows Recycle Bin. The only permanent step is
``empty_recycle_bin``, which needs its own explicit confirmation.
"""

from __future__ import annotations

import ctypes
import os
import re
import sys
import time
from ctypes import wintypes
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
from typing import Any, Callable, Iterable, Iterator

from . import history, keeplist
from .plan import verify_plan_manifest

IS_WINDOWS = os.name == "nt"

# Win32 Shell File Operations
FO_DELETE = 0x0003
FOF_SILENT = 0x0004
FOF_NOCONFIRMATION = 0x0010
FOF_ALLOWUNDO = 0x0040
FOF_NOERRORUI = 0x0400

# Shell DE_* results that matter to a user; they are not ordinary Win32 errors.
_SHELL_ERRORS = {
    0x05: "access denied; run ReconSpace as administrator",
    0x20: "a program is still using it",
    0x75: "the operation was cancelled",
    0x78: "access denied; run ReconSpace as administrator",
    0x79: "the path is too long for the Recycle Bin",
    0x7C: "the path is invalid",
    0x402: "the path no longer exists",
}

# Files whose loss destroys a VM, mailbox or vault. Never recycled, alone or inside a folder.
STATEFUL_EXTENSIONS = {
    ".vhd", ".vhdx", ".avhdx", ".vdi", ".vmdk", ".qcow2", ".vmem", ".vmsn", ".vmss",
    ".pst", ".ost", ".kdbx",
}

# Files younger than this inside TEMP may belong to a running installer.
TEMP_MIN_AGE_SECONDS = 24 * 3600

# A folder with more entries than this is not checked for recent files to the end; it is kept instead.
MAX_RECENCY_ENTRIES = 200_000

_MOVED: ContextVar[list[tuple[str, int]] | None] = ContextVar("reconspace_moved", default=None)


@contextmanager
def recording() -> Iterator[list[tuple[str, int]]]:
    """Collect (path, size) of everything that goes to the Recycle Bin inside this block."""
    moved: list[tuple[str, int]] = []
    token = _MOVED.set(moved)
    try:
        yield moved
    finally:
        _MOVED.reset(token)


def _note(items: Iterable[tuple[str, int]]) -> None:
    moved = _MOVED.get()
    if moved is not None:
        moved.extend(items)


class SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("wFunc", wintypes.UINT),
        ("pFrom", wintypes.LPCWSTR),
        ("pTo", wintypes.LPCWSTR),
        ("fFlags", wintypes.WORD),
        ("fAnyOperationsAborted", wintypes.BOOL),
        ("hNameMappings", ctypes.c_void_p),
        ("lpszProgressTitle", wintypes.LPCWSTR),
    ]


class SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("i64Size", ctypes.c_int64), ("i64NumItems", ctypes.c_int64)]


# --- path safety -----------------------------------------------------------------

def _clean_norm(path: str) -> str:
    text = path.strip()
    if text.startswith("\\\\?\\") and not text.upper().startswith("\\\\?\\UNC\\"):
        text = text[4:]
    if re.fullmatch(r"[A-Za-z]:", text):
        text += "\\"  # "C:" alone means the current directory on C:, never the drive root.
    return os.path.normcase(os.path.normpath(os.path.abspath(text)))


def _is_link(path: str) -> bool:
    """True for symlinks and NTFS junctions (os.path.islink misses junctions)."""
    if os.path.islink(path):
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction:
        return bool(isjunction(path))
    try:
        return getattr(os.lstat(path), "st_reparse_tag", 0) == 0xA0000003
    except OSError:
        return False


def _entry_is_link(entry: os.DirEntry) -> bool:
    if entry.is_symlink():
        return True
    isjunction = getattr(entry, "is_junction", None)
    return bool(isjunction()) if isjunction else _is_link(entry.path)


def _in_tree(path: str, tree: str) -> bool:
    return path == tree or path.startswith(tree.rstrip(os.sep) + os.sep)


@lru_cache(maxsize=1)
def redirected_shell_folders() -> tuple[str, ...]:
    """Personal folders moved elsewhere, e.g. Documents on D: or inside OneDrive."""
    if not IS_WINDOWS:
        return ()
    import winreg

    found: list[str] = []
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            for name in ("Desktop", "Personal", "My Pictures", "My Music", "My Video"):
                try:
                    value = os.path.expandvars(str(winreg.QueryValueEx(key, name)[0]))
                except OSError:
                    continue
                if os.path.isabs(value) and os.path.splitdrive(value)[1] not in ("", "\\"):
                    found.append(value)
    except OSError:
        pass
    return tuple(found)


def _temp_roots() -> set[str]:
    roots = {os.environ.get("TEMP", ""), os.environ.get("TMP", "")}
    if os.environ.get("LOCALAPPDATA"):
        roots.add(os.path.join(os.environ["LOCALAPPDATA"], "Temp"))
    return {_clean_norm(form) for root in roots if root for form in (root, os.path.realpath(root))}


def managed_cleanup_dirs() -> dict[str, str]:
    """Windows-owned folders whose *contents* are disposable. The folders themselves stay."""
    win = os.environ.get("SystemRoot", "C:\\Windows")
    data = os.environ.get("ProgramData", "C:\\ProgramData")
    wer = os.path.join(data, "Microsoft", "Windows", "WER")
    delivery = os.path.join(
        win, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization",
    )
    dirs = {
        os.path.join(win, "Temp"): "Windows temporary files",
        os.path.join(win, "SystemTemp"): "Windows system temporary files",
        os.path.join(win, "ServiceProfiles", "LocalService", "AppData", "Local", "Temp"): "Local service temporary files",
        os.path.join(win, "ServiceProfiles", "NetworkService", "AppData", "Local", "Temp"): "Network service temporary files",
        os.path.join(win, "SoftwareDistribution", "Download"): "Windows Update downloads",
        os.path.join(win, "Minidump"): "Windows crash dumps",
        os.path.join(win, "LiveKernelReports"): "Live kernel reports",
        os.path.join(win, "Logs", "CBS"): "Windows servicing logs",
        os.path.join(delivery, "Logs"): "Delivery Optimization logs",
        os.path.join(delivery, "Cache"): "Delivery Optimization cache",
        os.path.join(wer, "ReportArchive"): "Windows error report archive",
        os.path.join(wer, "ReportQueue"): "Windows error report queue",
    }
    return {_clean_norm(path): label for path, label in dirs.items()}


def is_managed_cleanup_dir(path: str) -> bool:
    return bool(path) and not _is_link(path) and _clean_norm(path) in managed_cleanup_dirs()


def is_contents_only_dir(path: str) -> bool:
    """Folders Windows and apps expect to exist: empty them, never remove them."""
    if not path or _is_link(path):
        return False
    norm = _clean_norm(path)
    return norm in _temp_roots() or norm in managed_cleanup_dirs()


def _protected_locations() -> tuple[list[str], list[str]]:
    """(trees protected with everything below them, folders protected only themselves)."""
    env = os.environ.get
    drive = env("SystemDrive", "C:").rstrip("\\/") + "\\"
    users = os.path.join(drive, "Users")
    profile = env("USERPROFILE", "")
    local, roaming = env("LOCALAPPDATA", ""), env("APPDATA", "")

    trees = [env("SystemRoot", "C:\\Windows")]
    trees += [os.path.join(drive, name) for name in (
        "Program Files", "Program Files (x86)", "Recovery", "System Volume Information", "$Recycle.Bin",
        "Boot", "EFI", "PerfLogs", "Windows.old",
    )]
    trees += [os.path.join(drive, "ProgramData", name) for name in ("Microsoft", "Package Cache")]
    trees += [os.path.join(users, name) for name in ("Default", "Public", "All Users")]
    # ReconSpace itself and the Python running it.
    trees += [os.path.dirname(os.path.abspath(__file__)), os.path.dirname(os.path.abspath(sys.executable))]
    trees += redirected_shell_folders()
    trees += [env(name, "") for name in (
        "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "OneDrive", "OneDriveConsumer", "OneDriveCommercial",
    )]

    exact = [users, os.path.join(drive, "ProgramData")]
    if profile:
        trees += [os.path.join(profile, name) for name in (
            "Desktop", "Documents", "Pictures", "Music", "Videos", "Contacts", "Searches", "Saved Games",
            ".ssh", ".gnupg", ".aws", ".azure", ".kube",
        )]
        exact += [profile]
        exact += [os.path.join(profile, *parts) for parts in (
            ("Downloads",), ("OneDrive",), ("AppData",), ("AppData", "LocalLow"),
        )]
    for base in filter(None, (local, roaming)):
        exact += [base, os.path.join(base, "Microsoft")]
        trees += [os.path.join(base, "Microsoft", name) for name in (
            "Credentials", "Vault", "Crypto", "Protect", "SystemCertificates", "Office",
        )]
    if local:
        exact += [os.path.join(local, "Packages"), os.path.join(local, "Programs")]
        trees.append(os.path.join(local, "ReconSpace"))  # rollback ledgers and backups
    return [_clean_norm(t) for t in trees if t], [_clean_norm(e) for e in exact]


def is_system_protected_path(path: str) -> bool:
    """True when a path must never be recycled: OS, personal, credential or link paths."""
    if not path or not isinstance(path, str) or not path.strip() or "\x00" in path:
        return True
    clean = _clean_norm(path)
    if _is_link(clean):
        return True
    # Resolve junctions in parent folders and 8.3 names, so C:\PROGRA~1 cannot slip through.
    try:
        resolved = _clean_norm(os.path.realpath(clean))
    except OSError:
        return True

    trees, exact = _protected_locations()
    users = _clean_norm(os.path.join(os.environ.get("SystemDrive", "C:").rstrip("\\/") + "\\", "Users"))
    profile = os.environ.get("USERPROFILE", "")
    profile = _clean_norm(profile) if profile else ""

    for candidate in {clean, resolved}:
        parts = [part for part in os.path.splitdrive(candidate)[1].split(os.sep) if part]
        if not parts or parts[0] in {"$recycle.bin", "system volume information"}:
            return True
        # A folder that *contains* a protected tree is just as dangerous as the tree.
        if any(_in_tree(candidate, tree) or _in_tree(tree, candidate) for tree in trees):
            return True
        if any(_in_tree(root, candidate) for root in exact):
            return True
        # Another person's profile on this PC.
        if profile and _in_tree(candidate, users) and not _in_tree(candidate, profile):
            return True
        # Whole browser profiles hold logins and history; only their cache folders are disposable.
        if parts[-1] == "user data":
            return True
        if len(parts) > 1 and parts[-2] in {"user data", "profiles"} and "cache" not in parts[-1]:
            return True
        # Source history, and any folder that is itself a repository.
        if ".git" in parts or os.path.exists(os.path.join(candidate, ".git")):
            return True
    return False


def measure_path(path: str) -> tuple[int, int, str]:
    """Return (bytes, files, first stateful file found) without following links."""
    if not os.path.isdir(path) or _is_link(path):
        try:
            size = os.lstat(path).st_size
        except OSError:
            return 0, 0, ""
        return size, 1, path if os.path.splitext(path)[1].lower() in STATEFUL_EXTENSIONS else ""
    total = files = 0
    stateful = ""
    stack = [path]
    while stack:
        try:
            with os.scandir(stack.pop()) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if not _entry_is_link(entry):
                                stack.append(entry.path)
                            continue
                        total += entry.stat(follow_symlinks=False).st_size
                        files += 1
                        if not stateful and os.path.splitext(entry.name)[1].lower() in STATEFUL_EXTENSIONS:
                            stateful = entry.path
                    except OSError:
                        continue
        except OSError:
            continue
    return total, files, stateful


# --- Recycle Bin -----------------------------------------------------------------

def _recycle_bin_limits(drive_root: str) -> tuple[bool, int | None]:
    """Return (deletes_permanently, capacity_bytes) for a volume's Recycle Bin."""
    import winreg

    buffer = ctypes.create_unicode_buffer(64)
    if not ctypes.windll.kernel32.GetVolumeNameForVolumeMountPointW(drive_root, buffer, 64):
        return False, None
    guid = re.search(r"\{[^}]+\}", buffer.value)
    if not guid:
        return False, None
    key_path = rf"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{guid.group(0)}"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            def read(name: str) -> int:
                try:
                    return int(winreg.QueryValueEx(key, name)[0])
                except (OSError, TypeError, ValueError):
                    return 0
            capacity = read("MaxCapacity")
            return bool(read("NukeOnDelete")), capacity * 1024 * 1024 if capacity else None
    except OSError:
        return False, None


def recycle_blocker(path: str, size: int = 0) -> str:
    """Explain why Windows would delete permanently instead of recycling, or return ''."""
    if not IS_WINDOWS:
        return ""
    clean = os.path.abspath(path)
    if clean.startswith("\\\\"):
        return "Windows Recycle Bin is not supported on UNC network shares; permanent deletion blocked"
    drive_root = os.path.splitdrive(clean)[0] + "\\"
    drive_type = ctypes.windll.kernel32.GetDriveTypeW(drive_root)
    if drive_type == 4:  # DRIVE_REMOTE
        return f"Windows Recycle Bin is not supported on remote drive {drive_root}; permanent deletion blocked"
    if drive_type == 2:  # DRIVE_REMOVABLE
        return f"Windows Recycle Bin is not available on removable drive {drive_root}; permanent deletion blocked"
    permanent, capacity = _recycle_bin_limits(drive_root)
    if permanent:
        return f"Recycle Bin is turned off for {drive_root}; permanent deletion blocked"
    if capacity is not None and size > capacity:
        return f"Larger than the Recycle Bin on {drive_root}; Windows would delete it permanently, so it was left alone"
    return ""


def _shell_recycle(paths: list[str]) -> tuple[bool, str]:
    """Send already-validated paths to the Recycle Bin in one shell operation."""
    # The shell wants each path null-terminated and the list double-null-terminated.
    source = ctypes.create_unicode_buffer("\x00".join(p.rstrip("\\/") for p in paths) + "\x00")
    op = SHFILEOPSTRUCTW()
    op.wFunc = FO_DELETE
    op.pFrom = ctypes.cast(source, wintypes.LPCWSTR)
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    code = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    if code == 0 and not op.fAnyOperationsAborted:
        return True, "Successfully moved to Windows Recycle Bin"
    reason = _SHELL_ERRORS.get(code, "the shell refused the operation" if code else "operation aborted")
    return False, f"Recycle operation failed (code {code}): {reason}"


KEPT = "On your list of things to never clean; left alone"


def safe_recycle_path(path: str) -> tuple[bool, str]:
    """Move one path to the Windows Recycle Bin, or refuse with a reason."""
    if not path or not os.path.lexists(path):
        return False, "Target path does not exist"
    if is_system_protected_path(path):
        return False, "Target path is protected by Windows safety invariants"
    if keeplist.touches(path):
        return False, KEPT
    size, _, stateful = measure_path(path)
    if stateful:
        return False, f"Contains a virtual disk, mailbox or vault file ({os.path.basename(stateful)}); left alone"
    blocked = recycle_blocker(path, size)
    if blocked:
        return False, blocked
    if not IS_WINDOWS:
        return True, "Simulated recycle operation on non-Windows environment"
    try:
        ok, message = _shell_recycle([os.path.abspath(path)])
        if ok:
            _note([(os.path.abspath(path), size)])
        return ok, message
    except (OSError, ValueError, ctypes.ArgumentError) as exc:
        return False, f"Recycle operation failed: {type(exc).__name__}: {exc}"


def _recycle_batch(batch: list[tuple[str, int]]) -> tuple[list[tuple[str, int]], str]:
    """Recycle validated (path, size) pairs. Returns (what really left, first error)."""
    if not batch or not IS_WINDOWS:
        _note(batch)
        return list(batch), ""
    first_error = ""
    _shell_recycle([item for item, _ in batch])
    # One locked file stops the whole shell batch, so retry what is left one by one.
    for item, _ in batch:
        if os.path.lexists(item):
            ok, message = _shell_recycle([item])
            if not ok and not first_error:
                first_error = f"{os.path.basename(item)}: {message}"
    gone = [(item, size) for item, size in batch if not os.path.lexists(item)]
    _note(gone)
    return gone, first_error


def recycle_files(files: Iterable[tuple[str, int]], dry_run: bool = False) -> dict[str, Any]:
    """Recycle individually chosen files. The caller decides which files; this refuses unsafe ones."""
    allowed: list[tuple[str, int]] = []
    failures: dict[str, str] = {}
    kept = keeplist.forms()
    for path, size in files:
        if keeplist.touches(path, kept):
            failures[path] = KEPT
        elif _is_link(path) or not os.path.isfile(path):
            failures[path] = "no longer a regular file"
        elif os.path.splitext(path)[1].lower() in STATEFUL_EXTENSIONS:
            failures[path] = "virtual disk, mailbox or vault file; left alone"
        else:
            blocked = recycle_blocker(path, size)
            if blocked:
                failures[path] = blocked
            else:
                allowed.append((path, size))
    done: list[tuple[str, int]] = []
    for start in range(0, len(allowed), 100):
        batch = allowed[start:start + 100]
        gone, error = (batch, "") if dry_run else _recycle_batch(batch)
        done += gone
        left = {item for item, _ in batch} - {item for item, _ in gone}
        failures.update({item: error or "a program is still using it" for item in left})
    return {"moved": [item for item, _ in done], "bytes": sum(size for _, size in done), "failures": failures}


def _recently_used(entry: os.DirEntry, cutoff: float) -> bool:
    """True when the entry, or any file at any depth inside it, arrived or changed after ``cutoff``.

    A folder's own date says little: writing to a file deep inside does not change it.
    """
    try:
        st = entry.stat(follow_symlinks=False)
        if max(st.st_mtime, st.st_ctime) >= cutoff:
            return True
        stack = [entry.path] if entry.is_dir(follow_symlinks=False) else []
        seen = 0
        while stack:
            with os.scandir(stack.pop()) as children:
                for child in children:
                    seen += 1
                    if seen > MAX_RECENCY_ENTRIES:
                        return True
                    if child.is_dir(follow_symlinks=False):
                        if not _entry_is_link(child):
                            stack.append(child.path)
                        continue
                    st = child.stat(follow_symlinks=False)
                    if max(st.st_mtime, st.st_ctime) >= cutoff:
                        return True
    except OSError:
        return True  # unreadable: assume it is in use
    return False


def recycle_folder_contents(path: str, min_age_seconds: float | None = None, dry_run: bool = False) -> dict[str, Any]:
    """Recycle what is inside a folder, keeping the folder and skipping anything in use."""
    age = TEMP_MIN_AGE_SECONDS if min_age_seconds is None else min_age_seconds
    cutoff = time.time() - age if age > 0 else float("inf")
    own = _clean_norm(os.path.dirname(os.path.abspath(__file__)))
    moved = moved_bytes = skipped = 0
    first_error = ""
    batch: list[tuple[str, int]] = []

    def flush() -> None:
        nonlocal moved, moved_bytes, skipped, first_error
        done, error = (list(batch), "") if dry_run else _recycle_batch(batch)
        first_error = first_error or error
        moved += len(done)
        moved_bytes += sum(size for _, size in done)
        skipped += len(batch) - len(done)
        batch.clear()

    try:
        with os.scandir(path) as listing:
            entries = list(listing)
    except OSError as exc:
        return {"ok": False, "bytes": 0, "moved": 0, "skipped": 0, "detail": f"Cannot open folder: {exc.strerror or exc}"}
    kept = keeplist.forms()
    for entry in entries:
        if keeplist.touches(entry.path, kept) or _entry_is_link(entry) or _in_tree(own, _clean_norm(entry.path)) or (age > 0 and _recently_used(entry, cutoff)):
            skipped += 1
            continue
        size, _, stateful = measure_path(entry.path)
        if stateful or recycle_blocker(entry.path, size):
            skipped += 1
            continue
        batch.append((entry.path, size))
        if len(batch) >= 100:
            flush()
    flush()
    detail = f"{'Would move' if dry_run else 'Moved'} {moved:,} item(s) to the Recycle Bin"
    if skipped:
        detail += f"; left {skipped:,} that are in use, recent or protected"
    if first_error:
        detail += f" ({first_error})"
    return {"ok": moved > 0 or not first_error, "bytes": moved_bytes, "moved": moved, "skipped": skipped, "detail": detail + "."}


def query_recycle_bin(drive_root: str | None = None) -> dict[str, Any]:
    """Size and item count of the Recycle Bin, for one drive or all of them."""
    if not IS_WINDOWS:
        return {"ok": False, "size_bytes": 0, "item_count": 0}
    info = SHQUERYRBINFO()
    info.cbSize = ctypes.sizeof(SHQUERYRBINFO)
    code = ctypes.windll.shell32.SHQueryRecycleBinW(drive_root, ctypes.byref(info))
    return {"ok": code == 0, "size_bytes": max(0, int(info.i64Size)), "item_count": max(0, int(info.i64NumItems))}


def recycle_bin_facts() -> dict[str, Any]:
    """Recycle Bin use, and how much the Windows drive's bin holds before it drops old items."""
    facts = query_recycle_bin()
    if IS_WINDOWS:
        facts["capacity_bytes"] = _recycle_bin_limits(os.environ.get("SystemDrive", "C:") + "\\")[1]
    return facts


def empty_recycle_bin(confirm: bool = False) -> tuple[bool, int, str]:
    """Permanently empty the Recycle Bin on every drive. Returns (ok, bytes_freed, message)."""
    if confirm is not True:
        return False, 0, "Emptying the Recycle Bin is permanent and needs explicit confirmation."
    if not IS_WINDOWS:
        return False, 0, "The Recycle Bin is available on Windows only."
    before = query_recycle_bin()
    if before["ok"] and not before["item_count"]:
        return True, 0, "The Recycle Bin is already empty."
    # No confirmation box, progress window or sound: the app has already asked.
    code = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 0x1 | 0x2 | 0x4)
    after = query_recycle_bin()
    freed = max(0, before["size_bytes"] - after["size_bytes"])
    if code != 0 and not freed:
        return False, 0, f"Windows could not empty the Recycle Bin (0x{code & 0xFFFFFFFF:08X})."
    removed = max(0, before["item_count"] - after["item_count"])
    history.record("empty", f"Recycle Bin emptied: {removed:,} items", freed_bytes=freed)
    return True, freed, f"Recycle Bin emptied: {removed:,} item(s) removed."


# --- programs holding caches open --------------------------------------------------

# Folder fragments, matched on whole path segments, and the programs that hold them open.
APP_PROCESS_LOCK_MAP = {
    "google\\chrome": ["chrome.exe"],
    "microsoft\\edge": ["msedge.exe"],
    "bravesoftware\\brave-browser": ["brave.exe"],
    "mozilla\\firefox": ["firefox.exe"],
    "appdata\\roaming\\discord": ["discord.exe"],
    "appdata\\roaming\\code": ["code.exe"],
    "appdata\\local\\spotify": ["spotify.exe"],
    "telegram desktop": ["telegram.exe"],
    "appdata\\roaming\\slack": ["slack.exe"],
    "appdata\\local\\vivaldi": ["vivaldi.exe"],
    "opera software": ["opera.exe"],
    "appdata\\roaming\\cursor": ["cursor.exe"],
    "appdata\\roaming\\notion": ["notion.exe"],
    "appdata\\roaming\\figma": ["figma.exe"],
    "appdata\\roaming\\obsidian": ["obsidian.exe"],
    "appdata\\roaming\\zoom": ["zoom.exe"],
    "appdata\\roaming\\microsoft\\teams": ["teams.exe"],
    "msteams_8wekyb3d8bbwe": ["ms-teams.exe"],
}


def running_processes() -> list[tuple[int, str]]:
    """(process ID, lower-case executable name) of every running process."""
    if not IS_WINDOWS:
        return []

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD),
            ("szExeFile", ctypes.c_wchar * 260),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    for name in ("Process32FirstW", "Process32NextW"):
        getattr(kernel32, name).argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    handle = kernel32.CreateToolhelp32Snapshot(0x2, 0)
    if handle in (None, wintypes.HANDLE(-1).value):
        return []
    found: list[tuple[int, str]] = []
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    try:
        more = kernel32.Process32FirstW(handle, ctypes.byref(entry))
        while more:
            found.append((entry.th32ProcessID, entry.szExeFile.lower()))
            more = kernel32.Process32NextW(handle, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(handle)
    return found


def running_process_names() -> set[str]:
    """Lower-case executable names of running processes."""
    return {name for _, name in running_processes()}


def check_active_process_locks(path: str, running: set[str] | None = None) -> list[str]:
    """Programs that are running and own this cache path."""
    if not path:
        return []
    norm = "\\" + os.path.normcase(os.path.abspath(path)).strip("\\") + "\\"
    owners = {proc for fragment, procs in APP_PROCESS_LOCK_MAP.items() if f"\\{fragment}\\" in norm for proc in procs}
    if not owners:
        return []
    return sorted(owners & (running_process_names() if running is None else running))


# --- cleanup entry points ----------------------------------------------------------

def clean_path(path: str, dry_run: bool = True, running: set[str] | None = None) -> dict[str, Any]:
    """Validate and recycle one target. Every cleanup route in the app goes through here."""
    def result(status: str, detail: str, size: int = 0) -> dict[str, Any]:
        return {"path": path, "status": status, "detail": detail, "freed_bytes": size}

    contents_only = is_contents_only_dir(path)
    if path and not contents_only and not os.path.lexists(path) and not is_system_protected_path(path):
        return result("SKIPPED_NOT_FOUND", "Target path does not exist on disk.")
    if not contents_only and is_system_protected_path(path):
        return result("REJECTED_PROTECTED_PATH", "Target path is protected by Windows system invariants.")
    if not contents_only and keeplist.touches(path):
        return result("REJECTED_KEPT", KEPT + ".")
    locks = check_active_process_locks(path, running)
    if locks:
        return result("SKIPPED_ACTIVE_PROCESS", f"Application actively running ({', '.join(locks)}). Close application to safely clean cache.")

    if contents_only:
        if not os.path.isdir(path):
            return result("SKIPPED_NOT_FOUND", "Target path does not exist on disk.")
        outcome = recycle_folder_contents(path, dry_run=dry_run)
        if dry_run:
            status = "SIMULATED_RECYCLE"
        elif outcome["moved"]:
            status = "SUCCESS_RECYCLED"
        else:
            status = "SKIPPED_IN_USE" if outcome["ok"] else "FAILED"
        return result(status, outcome["detail"], outcome["bytes"])

    size, _, stateful = measure_path(path)
    if stateful:
        return result("REJECTED_PROTECTED_PATH", f"Contains a virtual disk, mailbox or vault file ({os.path.basename(stateful)}); left alone.")
    blocked = recycle_blocker(path, size)
    if blocked:
        return result("FAILED", blocked)
    if dry_run:
        return result("SIMULATED_RECYCLE", "Dry run: path would be safely moved to Windows Recycle Bin.", size)
    ok, message = _shell_recycle([os.path.abspath(path)]) if IS_WINDOWS else (True, "Simulated recycle operation")
    if ok:
        _note([(os.path.abspath(path), size)])
        return result("SUCCESS_RECYCLED", message, size)
    if os.path.isdir(path):
        # Something inside is open. Take what is free and leave the rest.
        outcome = recycle_folder_contents(path, min_age_seconds=0)
        if outcome["moved"]:
            return result("SUCCESS_RECYCLED", outcome["detail"], outcome["bytes"])
    return result("FAILED", message)


def drop_nested_paths(paths: Iterable[str]) -> list[str]:
    """Remove repeats and anything already covered by a selected parent folder."""
    kept: list[str] = []
    seen: set[str] = set()
    parents: set[str] = set()
    for path in sorted(paths, key=lambda p: len(_clean_norm(p))):
        norm = _clean_norm(path)
        current, covered = norm, norm in seen
        while not covered and os.path.dirname(current) != current:
            current = os.path.dirname(current)
            covered = current in parents
        if covered:
            continue
        seen.add(norm)
        kept.append(path)
        # A parent that will be refused covers nothing; its children stand on their own.
        if is_contents_only_dir(path) or not is_system_protected_path(path):
            parents.add(norm)
    return kept


def protect_last_copies(paths: list[str], duplicates: Iterable[dict[str, Any]] | None) -> tuple[list[str], list[dict[str, str]]]:
    """Never let a cleanup remove every copy of a duplicated file."""
    selected = {_clean_norm(p): p for p in paths}
    folders = {norm for norm, original in selected.items() if os.path.isdir(original)}
    held: list[dict[str, str]] = []

    def leaves(path: str) -> bool:
        norm = _clean_norm(path)
        return norm in selected or any(_in_tree(norm, folder) for folder in folders)

    for group in duplicates or ():
        copies = [p for p in (group.get("paths") or []) if isinstance(p, str)]
        chosen = [p for p in copies if _clean_norm(p) in selected]
        if not chosen or any(os.path.isfile(p) and not leaves(p) for p in copies):
            continue  # nothing selected here, or a real copy stays behind
        preferred = group.get("recommended_keep")
        keep = preferred if preferred in chosen else chosen[0]
        held.append({"path": selected.pop(_clean_norm(keep)), "reason": "Last remaining copy of a duplicated file; kept"})
    return list(selected.values()), held


def execute_approved_plan(
    plan_data: dict[str, Any],
    dry_run: bool = True,
    confirm: bool = False,
    approved_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Execute user-approved plan items with strict cryptographic and safety preconditions."""
    def refuse(error: str) -> dict[str, Any]:
        return {"success": False, "error": error, "dry_run": dry_run, "actions": [], "freed_bytes": 0}

    if not isinstance(plan_data, dict):
        return refuse("Plan manifest must be a dictionary object")
    valid, reason = verify_plan_manifest(plan_data)
    if not valid:
        return refuse(f"Plan manifest integrity verification failed: {reason}")

    items = [item for item in plan_data.get("items") or [] if isinstance(item, dict)]
    approved = set(approved_ids or [])
    running = running_process_names()
    actions: list[dict[str, Any]] = [
        {
            "id": unknown, "path": "", "status": "REJECTED_UNKNOWN_ID", "freed_bytes": 0,
            "detail": f"Item ID '{unknown}' was not found in the plan manifest.",
        }
        for unknown in sorted(approved - {item.get("id") for item in items})
    ]
    for item in items:
        if item.get("id") not in approved and item.get("approval_status") != "APPROVED":
            continue
        path = item.get("path") or ""
        disposition = item.get("disposition")
        # Strict safety guard: only probably_safe_cleanup disposition is executable.
        if disposition != "probably_safe_cleanup":
            outcome = {
                "status": "REJECTED_UNSAFE_DISPOSITION", "freed_bytes": 0,
                "detail": f"Disposition '{disposition}' cannot be executed automatically; manual user action required.",
            }
        elif not dry_run and confirm is not True:
            outcome = {
                "status": "REJECTED_NO_CONFIRMATION", "freed_bytes": 0,
                "detail": "Execution requires explicit user confirmation flag.",
            }
        else:
            outcome = clean_path(path, dry_run=dry_run, running=running)
        actions.append({**outcome, "id": item.get("id"), "path": path})

    return {
        "success": True,
        "dry_run": dry_run,
        "manifest_verified": True,
        "manifest_sha256": plan_data.get("manifest_sha256"),
        "total_actions": len(actions),
        "total_freed_bytes": sum(a["freed_bytes"] for a in actions),
        "timestamp": time.time(),
        "actions": actions,
    }


def execute_action_pipeline(
    paths: list[str],
    dry_run: bool = True,
    confirm: bool = False,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Recycle approved targets one by one, reporting what happened to each."""
    invalid: list[dict[str, Any]] = []
    valid: list[str] = []
    for raw in paths:
        if isinstance(raw, str) and raw.strip():
            valid.append(os.path.abspath(raw.strip()))
        else:
            invalid.append({
                "path": "" if raw is None else str(raw), "status": "REJECTED_INVALID_PATH",
                "detail": "Path is empty or invalid string.", "freed_bytes": 0,
            })
    targets = drop_nested_paths(valid)
    total = len(invalid) + len(targets)
    running = running_process_names()
    actions: list[dict[str, Any]] = []

    def record(action: dict[str, Any]) -> None:
        action["id"] = str(len(actions) + 1)
        actions.append(action)
        if progress_callback:
            progress_callback({"index": len(actions), "total": total, "action": action})

    for action in invalid:
        record(action)
    for path in targets:
        if not dry_run and confirm is not True:
            record({
                "path": path, "status": "REJECTED_NO_CONFIRMATION",
                "detail": "Live execution requires explicit confirm=True confirmation.", "freed_bytes": 0,
            })
        else:
            record(clean_path(path, dry_run=dry_run, running=running))

    return {
        "success": True,
        "dry_run": dry_run,
        "total_actions": len(actions),
        "total_freed_bytes": sum(a["freed_bytes"] for a in actions),
        "timestamp": time.time(),
        "actions": actions,
    }
