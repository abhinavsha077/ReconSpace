"""Smart Care: a fast, targeted junk and clutter scan.

The full ReconSpace audit walks an entire drive and gathers dozens of host
inventories. That is useful evidence, but it is not how a care tool such as
CleanMyMac finds junk. Those tools look only in the places where regenerable
junk is known to live (temp folders, caches, logs, crash dumps, update
caches, the Recycle Bin) and in a handful of user folders for clutter. That
is why they finish in seconds on any drive size.

This module does the same for Windows. Every category walks only its own
folders, categories run in parallel threads, and each result item carries an
id that the action layer (``careactions``) can later clean. Paths never come
from the browser: the dashboard sends item ids, and the server re-checks each
id against the targets it resolved itself.
"""
from __future__ import annotations

import fnmatch
import hashlib
import os
import stat as statmod
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass, field
from typing import Callable, Iterable, Mapping

IS_WINDOWS = os.name == "nt"
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
_CLOUD_MASK = FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS

HOUR = 3600.0
DAY = 86400.0

# Modules shown in the dashboard, in CleanMyMac order.
MODULES = ("cleanup", "protection", "performance", "applications", "clutter")


class SmartScanCancelled(RuntimeError):
    pass


@dataclass(frozen=True)
class JunkTarget:
    """One known junk location family.

    ``roots`` are tuples whose first element is an environment variable name
    (resolved from the supplied environment, never from the browser) and the
    rest are path segments. A segment may contain ``*`` to fan out across, for
    example, every browser profile.
    """

    id: str
    module: str
    group: str
    label: str
    description: str
    roots: tuple[tuple[str, ...], ...]
    patterns: tuple[str, ...] = ("*",)
    min_age_hours: float = 0.0
    recursive: bool = True
    action: str = "delete"          # delete | recycle | empty_recycle_bin | manual
    preselect: bool = True
    safety: str = "safe"            # safe | review
    needs_admin: bool = False
    note: str = ""
    max_depth: int = 64


def _browser_roots(base_env: str, *segments: str) -> list[tuple[str, ...]]:
    return [(base_env, *segments, profile) for profile in ("Default", "Profile *", "Guest Profile")]


def _chromium_cache_roots() -> tuple[tuple[str, ...], ...]:
    browsers = [
        ("LOCALAPPDATA", "Google", "Chrome", "User Data"),
        ("LOCALAPPDATA", "Microsoft", "Edge", "User Data"),
        ("LOCALAPPDATA", "BraveSoftware", "Brave-Browser", "User Data"),
        ("LOCALAPPDATA", "Vivaldi", "User Data"),
        ("APPDATA", "Opera Software", "Opera Stable"),
        ("APPDATA", "Opera Software", "Opera GX Stable"),
    ]
    roots: list[tuple[str, ...]] = []
    for base in browsers:
        profiles = [base] if base[0] == "APPDATA" else [(*base, p) for p in ("Default", "Profile *", "Guest Profile")]
        for prof in profiles:
            for sub in (("Cache", "Cache_Data"), ("Code Cache",), ("GPUCache",), ("Service Worker", "CacheStorage"), ("Service Worker", "ScriptCache")):
                roots.append((*prof, *sub))
        if base[0] == "LOCALAPPDATA":
            roots.append((*base, "ShaderCache"))
            roots.append((*base, "GrShaderCache"))
            roots.append((*base, "Crashpad", "reports"))
    return tuple(roots)


def _electron_cache_roots() -> tuple[tuple[str, ...], ...]:
    apps = [
        ("APPDATA", "discord"), ("APPDATA", "Slack"), ("APPDATA", "Microsoft", "Teams"),
        ("APPDATA", "Code"), ("APPDATA", "Cursor"), ("APPDATA", "Notion"), ("APPDATA", "Figma"),
        ("APPDATA", "WhatsApp"), ("APPDATA", "Zoom"), ("APPDATA", "obsidian"),
        ("LOCALAPPDATA", "Packages", "MSTeams_8wekyb3d8bbwe", "LocalCache", "Microsoft", "MSTeams", "EBWebView", "Default"),
    ]
    roots: list[tuple[str, ...]] = []
    for base in apps:
        for sub in (("Cache",), ("Cache", "Cache_Data"), ("Code Cache",), ("GPUCache",), ("Service Worker", "CacheStorage"), ("CachedData",), ("logs",)):
            roots.append((*base, *sub))
    roots.append(("LOCALAPPDATA", "Spotify", "Data"))
    roots.append(("LOCALAPPDATA", "Spotify", "Browser", "Cache"))
    return tuple(roots)


JUNK_TARGETS: tuple[JunkTarget, ...] = (
    # ---- Cleanup / System junk -------------------------------------------------
    JunkTarget("user_temp", "cleanup", "System junk", "Temporary files",
               "Files apps left in your temp folder. Files changed in the last day are left alone.",
               (("TEMP",),), min_age_hours=24),
    JunkTarget("windows_temp", "cleanup", "System junk", "Windows temporary files",
               "Temporary files in the Windows temp folder older than a day.",
               (("SystemRoot", "Temp"),), min_age_hours=24, needs_admin=True),
    JunkTarget("thumbnail_cache", "cleanup", "System junk", "Thumbnail and icon cache",
               "File Explorer rebuilds these previews automatically. Files in use are skipped.",
               (("LOCALAPPDATA", "Microsoft", "Windows", "Explorer"),),
               patterns=("thumbcache_*.db", "iconcache_*.db"), recursive=False),
    JunkTarget("inet_cache", "cleanup", "System junk", "Internet cache",
               "Old Internet Explorer/WebView cache files.",
               (("LOCALAPPDATA", "Microsoft", "Windows", "INetCache"),), min_age_hours=24),
    JunkTarget("shader_cache", "cleanup", "System junk", "Graphics shader cache",
               "DirectX, NVIDIA and AMD shader caches. Games rebuild them on next launch.",
               (("LOCALAPPDATA", "D3DSCache"), ("LOCALAPPDATA", "NVIDIA", "DXCache"), ("LOCALAPPDATA", "NVIDIA", "GLCache"),
                ("LOCALAPPDATA", "AMD", "DxCache"), ("LOCALAPPDATA", "AMD", "DxcCache"), ("LOCALAPPDATA", "AMD", "GLCache"))),
    JunkTarget("windows_update_cache", "cleanup", "System junk", "Windows Update downloads",
               "Update packages Windows already downloaded and installed. Windows downloads again if it needs them.",
               (("SystemRoot", "SoftwareDistribution", "Download"),), min_age_hours=72, needs_admin=True),
    JunkTarget("delivery_optimization", "cleanup", "System junk", "Delivery Optimization cache",
               "Update pieces Windows keeps to share with other PCs.",
               (("SystemRoot", "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization", "Cache"),),
               needs_admin=True),
    JunkTarget("error_reports", "cleanup", "System junk", "Error reports",
               "Windows Error Reporting files that were already sent or queued.",
               (("ProgramData", "Microsoft", "Windows", "WER", "ReportArchive"), ("ProgramData", "Microsoft", "Windows", "WER", "ReportQueue"),
                ("LOCALAPPDATA", "Microsoft", "Windows", "WER", "ReportArchive"), ("LOCALAPPDATA", "Microsoft", "Windows", "WER", "ReportQueue"))),
    JunkTarget("crash_dumps", "cleanup", "System junk", "Crash dumps",
               "Memory dumps written when apps or Windows crashed. Only useful for debugging.",
               (("LOCALAPPDATA", "CrashDumps"), ("SystemRoot", "Minidump"), ("SystemRoot", "LiveKernelReports")),
               needs_admin=False),
    JunkTarget("system_memory_dump", "cleanup", "System junk", "Full memory dump",
               "The large MEMORY.DMP Windows saves after a blue screen.",
               (("SystemRoot",),), patterns=("MEMORY.DMP",), recursive=False, needs_admin=True, preselect=False, safety="review"),
    JunkTarget("windows_logs", "cleanup", "System junk", "Old system logs",
               "Windows log files older than two weeks.",
               (("SystemRoot", "Logs"), ("SystemRoot", "Panther")),
               patterns=("*.log", "*.etl", "*.cab", "*.old"), min_age_hours=14 * 24, needs_admin=True),
    JunkTarget("app_logs", "cleanup", "System junk", "App logs and crash reports",
               "Logs and crash reports apps keep in their local data folders.",
               (("LOCALAPPDATA", "*", "logs"), ("LOCALAPPDATA", "*", "Logs"), ("LOCALAPPDATA", "*", "CrashReports"), ("LOCALAPPDATA", "*", "Crashpad", "reports")),
               patterns=("*.log", "*.log.*", "*.dmp", "*.txt", "*.etl"), min_age_hours=7 * 24),
    JunkTarget("recycle_bin", "cleanup", "Trash", "Recycle Bin",
               "Files you already deleted. Emptying the Recycle Bin frees this space for good.",
               (), action="empty_recycle_bin"),
    JunkTarget("old_windows", "cleanup", "System junk", "Previous Windows installation",
               "Leftovers from a Windows upgrade (Windows.old). Windows protects these files, so remove them from Storage settings.",
               (("SystemDrive", "Windows.old"), ("SystemDrive", "$WINDOWS.~BT"), ("SystemDrive", "$WINDOWS.~WS")),
               action="manual", preselect=False, safety="review", needs_admin=True,
               note="Open Settings > System > Storage > Temporary files and tick Previous Windows installation(s)."),
    # ---- Cleanup / App junk ------------------------------------------------------
    JunkTarget("browser_cache", "cleanup", "Browser & app caches", "Browser caches",
               "Cached web pages and scripts for Chrome, Edge, Brave, Vivaldi and Opera. Sign-ins and history are kept. Close the browser for a full clean.",
               _chromium_cache_roots()),
    JunkTarget("firefox_cache", "cleanup", "Browser & app caches", "Firefox cache",
               "Cached web content for Firefox profiles. Sign-ins and history are kept.",
               (("LOCALAPPDATA", "Mozilla", "Firefox", "Profiles", "*", "cache2"),
                ("LOCALAPPDATA", "Mozilla", "Firefox", "Profiles", "*", "startupCache"))),
    JunkTarget("app_caches", "cleanup", "Browser & app caches", "App caches",
               "Caches of Teams, Discord, Slack, VS Code, Spotify, Zoom and other desktop apps. Close the app for a full clean.",
               _electron_cache_roots()),
    JunkTarget("store_app_cache", "cleanup", "Browser & app caches", "Store app temporary files",
               "Temporary and cache folders of Microsoft Store apps.",
               (("LOCALAPPDATA", "Packages", "*", "AC", "Temp"), ("LOCALAPPDATA", "Packages", "*", "AC", "INetCache"),
                ("LOCALAPPDATA", "Packages", "*", "TempState")), min_age_hours=24),
    # ---- Cleanup / Developer caches (review) ------------------------------------
    JunkTarget("dev_package_caches", "cleanup", "Developer caches", "Package manager caches",
               "Download caches of npm, pip, Yarn, NuGet, Cargo, Go and uv. Packages download again when needed, which can be slow.",
               (("LOCALAPPDATA", "npm-cache"), ("APPDATA", "npm-cache"), ("LOCALAPPDATA", "pip", "Cache"),
                ("LOCALAPPDATA", "Yarn", "Cache"), ("LOCALAPPDATA", "NuGet", "v3-cache"), ("LOCALAPPDATA", "NuGet", "plugins-cache"),
                ("USERPROFILE", ".cargo", "registry", "cache"), ("LOCALAPPDATA", "go-build"), ("LOCALAPPDATA", "uv", "cache"),
                ("LOCALAPPDATA", "pnpm-cache")),
               preselect=False, safety="review"),
    JunkTarget("dev_build_caches", "cleanup", "Developer caches", "Build tool caches",
               "Gradle, Maven-wrapper and JetBrains caches. Your next build re-downloads what it needs.",
               (("USERPROFILE", ".gradle", "caches"), ("USERPROFILE", ".gradle", "wrapper", "dists"),
                ("LOCALAPPDATA", "JetBrains", "*", "caches"), ("LOCALAPPDATA", "Microsoft", "VisualStudio", "*", "ComponentModelCache")),
               preselect=False, safety="review"),
    # ---- Protection / Privacy (never preselected) -------------------------------
    JunkTarget("recent_items", "protection", "Privacy", "Recent files list",
               "The list of recently opened files shown in Start and File Explorer. Your files are not touched.",
               (("APPDATA", "Microsoft", "Windows", "Recent"),), patterns=("*.lnk", "*.automaticDestinations-ms", "*.customDestinations-ms"),
               preselect=False, safety="review"),
    JunkTarget("browser_history", "protection", "Privacy", "Browsing history",
               "History and visited-site lists in Chromium browsers. Close the browser first. Bookmarks and passwords are kept.",
               tuple((*root[:-1], root[-1]) for root in
                     _browser_roots("LOCALAPPDATA", "Google", "Chrome", "User Data")
                     + _browser_roots("LOCALAPPDATA", "Microsoft", "Edge", "User Data")
                     + _browser_roots("LOCALAPPDATA", "BraveSoftware", "Brave-Browser", "User Data")),
               patterns=("History", "History-journal", "Visited Links", "Top Sites", "Top Sites-journal", "Shortcuts", "Shortcuts-journal"),
               recursive=False, preselect=False, safety="review"),
    JunkTarget("browser_cookies", "protection", "Privacy", "Cookies",
               "Browser cookies. You will be signed out of websites. Close the browser first.",
               tuple((*root, "Network") for root in
                     _browser_roots("LOCALAPPDATA", "Google", "Chrome", "User Data")
                     + _browser_roots("LOCALAPPDATA", "Microsoft", "Edge", "User Data")
                     + _browser_roots("LOCALAPPDATA", "BraveSoftware", "Brave-Browser", "User Data")),
               patterns=("Cookies", "Cookies-journal"), recursive=False, preselect=False, safety="review"),
)

# User folders searched for clutter (large & old files, downloads, duplicates).
CLUTTER_FOLDERS = ("Downloads", "Desktop", "Documents", "Videos", "Pictures", "Music")
INSTALLER_EXTENSIONS = {".exe", ".msi", ".msix", ".msixbundle", ".appx", ".zip", ".7z", ".rar", ".iso", ".img", ".dmg", ".cab", ".tar", ".gz"}
LARGE_FILE_MIN = 100 * 1024 * 1024
OLD_FILE_MIN = 25 * 1024 * 1024
OLD_FILE_AGE_DAYS = 365
DOWNLOAD_AGE_DAYS = 30
DUPLICATE_MIN = 1 * 1024 * 1024
MAX_ITEMS_PER_CATEGORY = 400
MAX_CLUTTER_FILES = 120_000


@dataclass
class CareItem:
    id: str
    category: str
    label: str
    path: str
    size_bytes: int
    file_count: int = 0
    modified_ts: float | None = None
    selected: bool = False
    action: str = "delete"
    detail: str = ""
    keep: bool = False        # duplicate groups: the copy that is kept
    group: str = ""           # duplicate group id


@dataclass
class CareCategory:
    id: str
    module: str
    group: str
    label: str
    description: str
    action: str
    safety: str
    preselect: bool
    needs_admin: bool = False
    note: str = ""
    size_bytes: int = 0
    file_count: int = 0
    skipped_locked_or_denied: int = 0
    items: list[CareItem] = field(default_factory=list)
    truncated: bool = False
    duration_seconds: float = 0.0
    error: str = ""


@dataclass
class SmartScanResult:
    scan_id: str
    started_at: float
    duration_seconds: float
    categories: list[CareCategory]
    summary: dict
    inventory: dict
    environment_ok: bool = True
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def default_environment() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()}
    if IS_WINDOWS:
        env.setdefault("SystemRoot", os.environ.get("SystemRoot", r"C:\Windows"))
        env.setdefault("SystemDrive", os.environ.get("SystemDrive", "C:"))
        env.setdefault("ProgramData", os.environ.get("ProgramData", r"C:\ProgramData"))
    return env


def _env_lookup(env: Mapping[str, str], name: str) -> str:
    if name in env:
        return env[name]
    lowered = name.lower()
    for key, value in env.items():
        if key.lower() == lowered:
            return value
    return ""


def _expand_segments(base: str, segments: Iterable[str]) -> list[str]:
    paths = [base]
    for seg in segments:
        next_paths: list[str] = []
        for p in paths:
            if any(ch in seg for ch in "*?["):
                try:
                    with os.scandir(p) as it:
                        for entry in it:
                            if fnmatch.fnmatch(entry.name.lower(), seg.lower()):
                                try:
                                    st = entry.stat(follow_symlinks=False)
                                except OSError:
                                    continue
                                if statmod.S_ISDIR(st.st_mode) and not (int(getattr(st, "st_file_attributes", 0) or 0) & FILE_ATTRIBUTE_REPARSE_POINT):
                                    next_paths.append(entry.path)
                except OSError:
                    continue
            else:
                next_paths.append(os.path.join(p, seg))
        paths = next_paths
        if not paths:
            break
    return paths


PERSONAL_FOLDERS = ("Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos", "OneDrive", "Favorites", "Contacts", "Saved Games")


def is_unsafe_root(path: str, env: Mapping[str, str], target_id: str = "", file_level: bool = False) -> bool:
    """Refuse junk roots that could only come from a misconfigured environment.

    A TEMP variable pointing at C:\\ or at the user profile must never turn
    "delete temp files" into "delete my files".
    """
    norm = os.path.normcase(os.path.normpath(os.path.abspath(path)))
    drive, rest = os.path.splitdrive(norm)
    parts = [p for p in rest.replace("/", os.sep).split(os.sep) if p]
    if len(parts) < 1 or (not drive and len(parts) < 2):
        return True  # a drive root or "/" itself
    if file_level:
        # Non-recursive, named-file targets (MEMORY.DMP, thumbcache_*.db) only
        # ever match those exact names inside the folder.
        return False
    protected_exact = []
    for var in ("USERPROFILE", "SystemRoot", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "APPDATA", "PUBLIC", "SystemDrive"):
        value = _env_lookup(env, var)
        if value:
            protected_exact.append(os.path.normcase(os.path.normpath(os.path.abspath(value + (os.sep if len(value) == 2 and value[1] == ":" else "")))))
    for value in protected_exact:
        # The root may not be one of these folders, nor a parent of one.
        if norm == value or value.startswith(norm.rstrip(os.sep) + os.sep):
            return True
    profile = _env_lookup(env, "USERPROFILE")
    if profile:
        for name in PERSONAL_FOLDERS:
            personal = os.path.normcase(os.path.normpath(os.path.join(profile, name)))
            if norm == personal or norm.startswith(personal + os.sep):
                return True
    if target_id in {"user_temp"} and not any(tok in parts[-1].lower() for tok in ("temp", "tmp")):
        return True
    return False


def resolve_target_roots(target: JunkTarget, env: Mapping[str, str]) -> list[str]:
    """Resolve a target's root templates to existing absolute directories."""
    resolved: list[str] = []
    seen: set[str] = set()
    for template in target.roots:
        if not template:
            continue
        base = _env_lookup(env, template[0]).strip()
        if not base:
            continue
        if len(base) == 2 and base[1] == ":":
            base += os.sep
        for path in _expand_segments(base, template[1:]):
            norm = os.path.normcase(os.path.normpath(os.path.abspath(path)))
            if norm in seen:
                continue
            try:
                st = os.stat(path, follow_symlinks=False)
            except OSError:
                continue
            if not statmod.S_ISDIR(st.st_mode) or int(getattr(st, "st_file_attributes", 0) or 0) & FILE_ATTRIBUTE_REPARSE_POINT or statmod.S_ISLNK(st.st_mode):
                continue
            if is_unsafe_root(path, env, target.id, file_level=(not target.recursive and target.patterns != ("*",))):
                continue
            seen.add(norm)
            resolved.append(os.path.normpath(os.path.abspath(path)))
    # A root nested inside another resolved root would double count.
    resolved.sort(key=len)
    unique: list[str] = []
    for path in resolved:
        n = os.path.normcase(path)
        if any(n.startswith(os.path.normcase(u) + os.sep) for u in unique):
            continue
        unique.append(path)
    return unique


def _matches(name: str, patterns: tuple[str, ...]) -> bool:
    if patterns == ("*",):
        return True
    lowered = name.lower()
    return any(fnmatch.fnmatch(lowered, pat.lower()) for pat in patterns)


def iter_target_files(root: str, target: JunkTarget, now: float | None = None,
                      cancel: Callable[[], bool] | None = None):
    """Yield (path, size, mtime) for files under ``root`` that the target covers.

    Never follows reparse points/junctions/symlinks and never yields
    cloud placeholders (opening those would download them).
    """
    now = time.time() if now is None else now
    cutoff = now - target.min_age_hours * HOUR if target.min_age_hours else None
    stack: list[tuple[str, int]] = [(root, 0)]
    checked = 0
    while stack:
        directory, depth = stack.pop()
        try:
            with os.scandir(directory) as it:
                for entry in it:
                    checked += 1
                    if cancel and checked % 512 == 0 and cancel():
                        raise SmartScanCancelled()
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    attrs = int(getattr(st, "st_file_attributes", 0) or 0)
                    mode = st.st_mode
                    if statmod.S_ISLNK(mode) or attrs & _CLOUD_MASK:
                        continue
                    if statmod.S_ISDIR(mode):
                        if target.recursive and depth < target.max_depth:
                            stack.append((entry.path, depth + 1))
                        continue
                    if not statmod.S_ISREG(mode):
                        continue
                    if not _matches(entry.name, target.patterns):
                        continue
                    if cutoff is not None and st.st_mtime > cutoff:
                        continue
                    yield entry.path, int(st.st_size), float(st.st_mtime)
        except PermissionError:
            yield directory, -1, 0.0   # sentinel: denied
        except OSError:
            continue


def _item_id(scan_id: str, *parts: str) -> str:
    digest = hashlib.sha256("\x1f".join((scan_id, *parts)).encode("utf-8", "surrogatepass")).hexdigest()
    return digest[:20]


def _scan_target(target: JunkTarget, env: Mapping[str, str], scan_id: str, now: float,
                 cancel: Callable[[], bool] | None) -> CareCategory:
    started = time.perf_counter()
    cat = CareCategory(
        id=target.id, module=target.module, group=target.group, label=target.label,
        description=target.description, action=target.action, safety=target.safety,
        preselect=target.preselect, needs_admin=target.needs_admin, note=target.note,
    )
    try:
        if target.action == "empty_recycle_bin":
            size, count = recycle_bin_size(env)
            cat.size_bytes, cat.file_count = size, count
            if size or count:
                cat.items.append(CareItem(
                    id=_item_id(scan_id, target.id), category=target.id, label="Recycle Bin (all drives)",
                    path="", size_bytes=size, file_count=count, selected=target.preselect, action=target.action,
                ))
            return cat
        for root in resolve_target_roots(target, env):
            if target.action == "manual":
                total, count = _dir_total(root, cancel)
                if total or count:
                    cat.items.append(CareItem(
                        id=_item_id(scan_id, target.id, root), category=target.id, label=os.path.basename(root) or root,
                        path=root, size_bytes=total, file_count=count, selected=False, action="manual", detail=target.note,
                    ))
                    cat.size_bytes += total
                    cat.file_count += count
                continue
            total = 0
            count = 0
            newest = None
            for path, size, mtime in iter_target_files(root, target, now=now, cancel=cancel):
                if size < 0:
                    cat.skipped_locked_or_denied += 1
                    continue
                total += size
                count += 1
                newest = mtime if newest is None else max(newest, mtime)
            if count:
                cat.items.append(CareItem(
                    id=_item_id(scan_id, target.id, root), category=target.id,
                    label=_friendly_root_label(root, env), path=root, size_bytes=total, file_count=count,
                    modified_ts=newest, selected=target.preselect, action=target.action,
                ))
                cat.size_bytes += total
                cat.file_count += count
        cat.items.sort(key=lambda it: it.size_bytes, reverse=True)
        if len(cat.items) > MAX_ITEMS_PER_CATEGORY:
            cat.items = cat.items[:MAX_ITEMS_PER_CATEGORY]
            cat.truncated = True
    except SmartScanCancelled:
        raise
    except Exception as exc:  # one broken location must not fail the whole scan
        cat.error = f"{type(exc).__name__}: {exc}"
    finally:
        cat.duration_seconds = round(time.perf_counter() - started, 3)
    return cat


def _dir_total(root: str, cancel: Callable[[], bool] | None = None) -> tuple[int, int]:
    probe = JunkTarget("probe", "cleanup", "", "", "", ())
    total = count = 0
    for _, size, _ in iter_target_files(root, probe, cancel=cancel):
        if size >= 0:
            total += size
            count += 1
    return total, count


def _friendly_root_label(root: str, env: Mapping[str, str]) -> str:
    """Short label such as 'Chrome · Default · Code Cache'."""
    norm = os.path.normcase(root)
    for var in ("LOCALAPPDATA", "APPDATA", "TEMP", "SystemRoot", "ProgramData", "USERPROFILE"):
        base = _env_lookup(env, var)
        if base and norm.startswith(os.path.normcase(os.path.normpath(base))):
            rest = os.path.relpath(root, base)
            parts = [p for p in rest.split(os.sep) if p not in (".", "User Data", "Local", "Roaming")]
            if not parts:
                return var.title() if var != "TEMP" else "Temp folder"
            if len(parts) > 4:
                parts = parts[:2] + ["…"] + parts[-2:]
            return " · ".join(parts)
    return root


def recycle_bin_size(env: Mapping[str, str] | None = None) -> tuple[int, int]:
    """Total bytes and item count in the Recycle Bin across all drives."""
    if IS_WINDOWS:
        try:
            import ctypes
            from ctypes import wintypes

            class SHQUERYRBINFO(ctypes.Structure):
                _fields_ = [("cbSize", wintypes.DWORD), ("i64Size", ctypes.c_longlong), ("i64NumItems", ctypes.c_longlong)]

            info = SHQUERYRBINFO()
            info.cbSize = ctypes.sizeof(SHQUERYRBINFO)
            res = ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
            if res == 0:
                return int(info.i64Size), int(info.i64NumItems)
        except Exception:
            pass
        return 0, 0
    # Test/non-Windows hook: a folder that stands in for the bin.
    fake = _env_lookup(env or {}, "RECONSPACE_FAKE_RECYCLE_BIN")
    if fake and os.path.isdir(fake):
        return _dir_total(fake)
    return 0, 0


# ---------------------------------------------------------------------------
# Clutter: large & old files, old downloads, duplicates in user folders.
# ---------------------------------------------------------------------------

def _clutter_roots(env: Mapping[str, str]) -> list[str]:
    profile = _env_lookup(env, "USERPROFILE")
    roots: list[str] = []
    if not profile:
        return roots
    for name in CLUTTER_FOLDERS:
        path = os.path.join(profile, name)
        if os.path.isdir(path) and not os.path.islink(path):
            roots.append(path)
    return roots


def _walk_user_files(roots: list[str], cancel: Callable[[], bool] | None):
    seen = 0
    for root in roots:
        stack = [root]
        while stack:
            directory = stack.pop()
            try:
                with os.scandir(directory) as it:
                    for entry in it:
                        seen += 1
                        if seen > MAX_CLUTTER_FILES:
                            return
                        if cancel and seen % 512 == 0 and cancel():
                            raise SmartScanCancelled()
                        try:
                            st = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        attrs = int(getattr(st, "st_file_attributes", 0) or 0)
                        if statmod.S_ISLNK(st.st_mode) or attrs & _CLOUD_MASK:
                            continue
                        if statmod.S_ISDIR(st.st_mode):
                            name = entry.name.lower()
                            # Project/tooling folders are handled by the full audit,
                            # not offered as clutter.
                            if name in {"node_modules", ".git", "venv", ".venv", "__pycache__", "$recycle.bin"}:
                                continue
                            stack.append(entry.path)
                        elif statmod.S_ISREG(st.st_mode):
                            yield root, entry.path, entry.name, int(st.st_size), float(st.st_mtime)
            except OSError:
                continue


def scan_clutter(env: Mapping[str, str], scan_id: str, now: float,
                 cancel: Callable[[], bool] | None = None) -> list[CareCategory]:
    from .duplicates import find_duplicate_groups

    started = time.perf_counter()
    roots = _clutter_roots(env)
    profile = _env_lookup(env, "USERPROFILE")
    downloads = os.path.normcase(os.path.join(profile, "Downloads")) if profile else ""
    large = CareCategory("large_old_files", "clutter", "My Clutter", "Large & old files",
                         "Files over 100 MB, and files over 25 MB you have not changed in a year, in your user folders. Selected files go to the Recycle Bin.",
                         "recycle", "review", False)
    old_downloads = CareCategory("old_downloads", "clutter", "My Clutter", "Old downloads",
                                 "Installers and archives in Downloads older than 30 days. Selected files go to the Recycle Bin.",
                                 "recycle", "review", False)
    dupes = CareCategory("duplicates", "clutter", "My Clutter", "Duplicate files",
                         "Identical copies (checked by content) over 1 MB. One copy of each is always kept; extra copies in Downloads are preselected.",
                         "recycle", "review", True)
    by_size: dict[int, list[str]] = {}
    meta: dict[str, tuple[int, float]] = {}
    for root, path, name, size, mtime in _walk_user_files(roots, cancel):
        age_days = (now - mtime) / DAY if mtime else 0
        dot = name.rfind(".")
        ext = name[dot:].lower() if dot > 0 else ""
        if size >= LARGE_FILE_MIN or (size >= OLD_FILE_MIN and age_days >= OLD_FILE_AGE_DAYS):
            large.items.append(CareItem(_item_id(scan_id, "large", path), "large_old_files", name, path, size, 1, mtime,
                                        False, "recycle", detail=f"{int(age_days)} days since last change"))
        if downloads and os.path.normcase(os.path.dirname(path)) == downloads and ext in INSTALLER_EXTENSIONS and age_days >= DOWNLOAD_AGE_DAYS:
            old_downloads.items.append(CareItem(_item_id(scan_id, "dl", path), "old_downloads", name, path, size, 1, mtime,
                                                False, "recycle", detail=f"Downloaded {int(age_days)} days ago"))
        if size >= DUPLICATE_MIN:
            by_size.setdefault(size, []).append(path)
            meta[path] = (size, mtime)
    candidates = {size: paths for size, paths in by_size.items() if len(paths) > 1}
    if candidates:
        from .duplicates import DuplicateScanCancelled
        try:
            groups, _errors = find_duplicate_groups(candidates, cancel=cancel)
        except DuplicateScanCancelled as exc:
            raise SmartScanCancelled() from exc
        for group in groups:
            if not group.reclaimable_bytes:
                continue  # hard-linked aliases: removing one frees nothing
            paths = sorted(group.paths, key=lambda p: (os.path.normcase(os.path.dirname(p)) == downloads, meta.get(p, (0, 0))[1]))
            keep = paths[0]  # prefer a copy outside Downloads, then the oldest
            gid = _item_id(scan_id, "dupgroup", group.sha256)
            for p in paths:
                in_downloads = os.path.normcase(os.path.dirname(p)) == downloads
                is_keep = p == keep
                dupes.items.append(CareItem(
                    _item_id(scan_id, "dup", p), "duplicates", os.path.basename(p), p, group.size_bytes_each, 1,
                    meta.get(p, (0, None))[1], selected=(not is_keep and in_downloads), action="recycle",
                    detail="Kept copy" if is_keep else f"Copy of {os.path.basename(keep)}", keep=is_keep, group=gid,
                ))
    for cat in (large, old_downloads, dupes):
        cat.items.sort(key=lambda it: (it.group, -it.size_bytes) if cat is dupes else (-it.size_bytes,))
        if len(cat.items) > MAX_ITEMS_PER_CATEGORY:
            cat.items = cat.items[:MAX_ITEMS_PER_CATEGORY]
            cat.truncated = True
        cat.size_bytes = sum(it.size_bytes for it in cat.items if not it.keep)
        cat.file_count = sum(1 for it in cat.items if not it.keep)
        cat.duration_seconds = round(time.perf_counter() - started, 3)
    return [large, old_downloads, dupes]


# ---------------------------------------------------------------------------
# Light host inventory for the Protection/Performance/Applications tiles.
# These are registry reads and at most one PowerShell call, run in parallel.
# ---------------------------------------------------------------------------

def collect_light_inventory(cancel: Callable[[], bool] | None = None) -> dict:
    from . import carehost

    jobs = {
        "startup": carehost.list_startup_items,
        "applications": carehost.list_applications,
        "defender": carehost.defender_status,
        "permissions": carehost.privacy_permissions,
        "memory": carehost.memory_status,
    }
    out: dict = {}
    with ThreadPoolExecutor(max_workers=len(jobs), thread_name_prefix="reconspace-care") as pool:
        futures = {name: pool.submit(fn) for name, fn in jobs.items()}
        for name, fut in futures.items():
            try:
                out[name] = fut.result(timeout=60)
            except Exception as exc:
                out[name] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    out["maintenance"] = carehost.maintenance_tasks()
    return out


def run_smart_scan(
    env: Mapping[str, str] | None = None,
    targets: tuple[JunkTarget, ...] = JUNK_TARGETS,
    include_clutter: bool = True,
    include_inventory: bool = True,
    progress: Callable[[dict], None] | None = None,
    cancel: Callable[[], bool] | None = None,
    workers: int = 8,
) -> SmartScanResult:
    env = dict(env or default_environment())
    started_wall = time.time()
    started = time.perf_counter()
    scan_id = hashlib.sha256(f"{started_wall}:{os.getpid()}:{threading.get_ident()}".encode()).hexdigest()[:12]
    now = time.time()
    categories: dict[str, CareCategory] = {}
    inventory: dict = {}
    lock = threading.Lock()
    done = 0
    total = len(targets) + (1 if include_clutter else 0) + (1 if include_inventory else 0)

    def report(label: str) -> None:
        nonlocal done
        with lock:
            done += 1
            current = done
        if progress:
            progress({"phase": "smart_scan", "done": current, "total": total, "detail": label})

    if progress:
        progress({"phase": "smart_scan", "done": 0, "total": total, "detail": "Looking in known junk locations…"})
    with ThreadPoolExecutor(max_workers=max(1, workers), thread_name_prefix="reconspace-smart") as pool:
        futures = {}
        for target in targets:
            futures[pool.submit(_scan_target, target, env, scan_id, now, cancel)] = ("target", target)
        if include_clutter:
            futures[pool.submit(scan_clutter, env, scan_id, now, cancel)] = ("clutter", None)
        if include_inventory:
            futures[pool.submit(collect_light_inventory, cancel)] = ("inventory", None)
        try:
            for fut in list(futures):
                kind, target = futures[fut]
                while not fut.done():
                    if cancel and cancel():
                        raise SmartScanCancelled()
                    wait([fut], timeout=0.2)
                try:
                    value = fut.result()
                except SmartScanCancelled:
                    raise
                except Exception as exc:
                    value = exc
                if kind == "target":
                    if isinstance(value, Exception):
                        value = CareCategory(target.id, target.module, target.group, target.label, target.description,
                                             target.action, target.safety, target.preselect, error=str(value))
                    categories[target.id] = value
                    report(target.label)
                elif kind == "clutter":
                    if not isinstance(value, Exception):
                        for cat in value:
                            categories[cat.id] = cat
                    report("My Clutter")
                else:
                    inventory = value if isinstance(value, dict) else {"error": str(value)}
                    report("Apps, startup and protection")
        except SmartScanCancelled:
            for fut in futures:
                fut.cancel()
            raise

    ordered = [categories[t.id] for t in targets if t.id in categories]
    ordered.extend(cat for cid, cat in categories.items() if cid not in {t.id for t in targets})
    _drop_overlaps(ordered, targets)
    summary = summarize(ordered, inventory)
    duration = round(time.perf_counter() - started, 3)
    notes = [
        "Smart Scan looks only in known junk locations and your user folders, so it is fast on any drive. Use Full audit for a complete drive map.",
        "Cache and temp files are deleted for good (apps rebuild them). Your own files (large, old, duplicate, downloads) go to the Recycle Bin.",
        "Files that are in use, newer than the safety age, or inside links/junctions are skipped automatically.",
    ]
    if not IS_WINDOWS:
        notes.append("Not running on Windows: Windows locations, Recycle Bin and host checks are unavailable.")
    return SmartScanResult(scan_id, started_wall, duration, ordered, summary, inventory, IS_WINDOWS, notes)


def _drop_overlaps(categories: list[CareCategory], targets: tuple[JunkTarget, ...]) -> None:
    """Make sure no folder is counted (or cleaned) by two categories.

    For example a TEMP variable that points at C:\\Windows\\Temp, or an app's
    logs folder inside the temp folder. The earlier category keeps the folder.
    """
    by_id = {t.id: t for t in targets}
    claimed: list[str] = []
    for cat in categories:
        target = by_id.get(cat.id)
        if target is None or target.action not in {"delete", "manual"}:
            continue
        kept = []
        for it in cat.items:
            n = os.path.normcase(it.path)
            if any(n == c or n.startswith(c.rstrip(os.sep) + os.sep) for c in claimed):
                continue
            kept.append(it)
        if len(kept) != len(cat.items):
            cat.items = kept
            cat.size_bytes = sum(it.size_bytes for it in kept)
            cat.file_count = sum(it.file_count for it in kept)
        if target.recursive and target.patterns == ("*",):
            claimed.extend(os.path.normcase(it.path) for it in kept)


def summarize(categories: list[CareCategory], inventory: dict) -> dict:
    by_module: dict[str, dict] = {m: {"size_bytes": 0, "selected_bytes": 0, "items": 0, "selected_items": 0} for m in MODULES}
    for cat in categories:
        row = by_module.setdefault(cat.module, {"size_bytes": 0, "selected_bytes": 0, "items": 0, "selected_items": 0})
        row["size_bytes"] += cat.size_bytes
        row["items"] += len([it for it in cat.items if not it.keep])
        for it in cat.items:
            if it.selected:
                row["selected_bytes"] += it.size_bytes
                row["selected_items"] += 1
    startup = inventory.get("startup") or {}
    apps = inventory.get("applications") or {}
    defender = inventory.get("defender") or {}
    maintenance = inventory.get("maintenance") or {}
    by_module["performance"]["startup_items"] = len(startup.get("items") or [])
    by_module["performance"]["startup_enabled"] = sum(1 for x in startup.get("items") or [] if x.get("enabled"))
    by_module["performance"]["maintenance_tasks"] = len(maintenance.get("tasks") or [])
    by_module["applications"]["installed"] = len(apps.get("items") or [])
    by_module["protection"]["defender"] = defender.get("summary") or ""
    by_module["protection"]["defender_ok"] = defender.get("protected")
    junk_selected = sum(row["selected_bytes"] for key, row in by_module.items() if key in {"cleanup", "clutter"})
    return {"modules": by_module, "selected_cleanup_bytes": junk_selected}
