"""Smart Care: a fast scan of the places where junk and clutter collect. Reads only.

The full audit maps a whole drive. Smart Care looks only at known disposable folders and at the
user's own folders for large, old and duplicate files. Every item gets an ID; ``careactions``
later cleans by ID, so a path never comes from the browser.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import stat as statmod
import threading
import time
import uuid
from collections import Counter
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Iterator

from . import apps, carehost, startup
from .duplicates import DuplicateScanCancelled, find_duplicate_groups
from .runner import (
    STATEFUL_EXTENSIONS,
    _entry_is_link,
    _is_link,
    check_active_process_locks,
    is_contents_only_dir,
    is_system_protected_path,
    measure_path,
    recycle_bin_facts,
    recycle_folder_contents,
    redirected_shell_folders,
    running_process_names,
)

# Links and cloud placeholders: following one leaves the folder, opening the other downloads it.
_SKIP_ATTRIBUTES = 0x400 | 0x1000 | 0x40000 | 0x400000

HOUR = 3600.0
DAY = 86400.0
CLUTTER_FOLDERS = ("Downloads", "Desktop", "Documents", "Videos", "Pictures", "Music")
INSTALLER_EXTENSIONS = {".exe", ".msi", ".msix", ".msixbundle", ".appx", ".zip", ".7z", ".rar", ".iso", ".img", ".cab", ".tar", ".gz"}
LARGE_FILE_MIN = 100 * 1024 * 1024
OLD_FILE_MIN = 25 * 1024 * 1024
OLD_FILE_AGE_DAYS = 365
DOWNLOAD_AGE_DAYS = 30
DUPLICATE_MIN = 1024 * 1024
MAX_ITEMS_PER_CATEGORY = 400
MAX_CLUTTER_FILES = 120_000

CancelCheck = Callable[[], bool]
Root = tuple[str, ...]


class SmartScanCancelled(RuntimeError):
    pass


@dataclass(frozen=True)
class JunkTarget:
    """One family of disposable folders.

    A root is an environment variable name followed by folder names; ``*`` matches any folder.
    With ``patterns``, only matching files are touched and the folder itself always stays.
    """

    id: str
    group: str
    label: str
    description: str
    roots: tuple[Root, ...]
    module: str = "cleanup"
    patterns: tuple[str, ...] = ()
    recursive: bool = False
    min_age_hours: float = 0.0
    preselect: bool = True
    action: str = "recycle"  # recycle | manual
    needs_admin: bool = False
    note: str = ""


_CHROMIUM: tuple[Root, ...] = (
    ("LOCALAPPDATA", "Google", "Chrome", "User Data"),
    ("LOCALAPPDATA", "Microsoft", "Edge", "User Data"),
    ("LOCALAPPDATA", "BraveSoftware", "Brave-Browser", "User Data"),
    ("LOCALAPPDATA", "Vivaldi", "User Data"),
)
_PROFILES = ("Default", "Profile *", "Guest Profile")
_ELECTRON: tuple[Root, ...] = (
    ("APPDATA", "discord"), ("APPDATA", "Slack"), ("APPDATA", "Microsoft", "Teams"), ("APPDATA", "Code"), ("APPDATA", "Cursor"),
    ("APPDATA", "Notion"), ("APPDATA", "Figma"), ("APPDATA", "Zoom"), ("APPDATA", "obsidian"),
    ("LOCALAPPDATA", "Packages", "MSTeams_8wekyb3d8bbwe", "LocalCache", "Microsoft", "MSTeams", "EBWebView", "Default"),
)
_CACHES = ("Cache", "Code Cache", "GPUCache")


def _profiles(*tail: str) -> tuple[Root, ...]:
    return tuple((*base, profile, *tail) for base in _CHROMIUM for profile in _PROFILES)


JUNK_TARGETS: tuple[JunkTarget, ...] = (
    JunkTarget("user_temp", "System junk", "Temporary files", "Files apps left in your temp folder. Anything used or added in the last day is kept.",
               (("TEMP",),)),
    JunkTarget("windows_temp", "System junk", "Windows temporary files", "Temporary files in the Windows folder older than a day.",
               (("SystemRoot", "Temp"),), needs_admin=True),
    JunkTarget("thumbnail_cache", "System junk", "Thumbnail and icon cache", "File Explorer rebuilds these previews by itself.",
               (("LOCALAPPDATA", "Microsoft", "Windows", "Explorer"),), patterns=("thumbcache_*.db", "iconcache_*.db")),
    JunkTarget("inet_cache", "System junk", "Internet cache", "Old web content cached by Windows itself.",
               (("LOCALAPPDATA", "Microsoft", "Windows", "INetCache"),), min_age_hours=24),
    JunkTarget("shader_cache", "System junk", "Graphics shader cache", "Games rebuild these on the next launch.",
               (("LOCALAPPDATA", "D3DSCache"), ("LOCALAPPDATA", "NVIDIA", "DXCache"), ("LOCALAPPDATA", "NVIDIA", "GLCache"),
                ("LOCALAPPDATA", "AMD", "DxCache"), ("LOCALAPPDATA", "AMD", "DxcCache"), ("LOCALAPPDATA", "AMD", "GLCache"))),
    JunkTarget("windows_update_cache", "System junk", "Windows Update downloads", "Windows downloads these again if it needs them.",
               (("SystemRoot", "SoftwareDistribution", "Download"),), needs_admin=True),
    JunkTarget("delivery_optimization", "System junk", "Delivery Optimization cache", "Update pieces Windows keeps to share with other PCs.",
               (("SystemRoot", "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization", "Cache"),),
               needs_admin=True),
    JunkTarget("error_reports", "System junk", "Error reports", "Crash reports Windows has already handled.",
               (("LOCALAPPDATA", "Microsoft", "Windows", "WER", "ReportArchive"),)),
    JunkTarget("windows_error_reports", "System junk", "Windows error reports", "Error reports shared by every user of this PC.",
               (("ProgramData", "Microsoft", "Windows", "WER", "ReportArchive"), ("ProgramData", "Microsoft", "Windows", "WER", "ReportQueue")),
               needs_admin=True),
    JunkTarget("crash_dumps", "System junk", "App crash dumps", "Memory snapshots saved when apps crash. Only useful for debugging.",
               (("LOCALAPPDATA", "CrashDumps"),)),
    JunkTarget("app_logs", "System junk", "App logs", "Log files older than a week.",
               (("LOCALAPPDATA", "*", "logs"),), patterns=("*.log", "*.log.*", "*.etl", "*.dmp"), recursive=True, min_age_hours=7 * 24),
    JunkTarget("old_windows", "System junk", "Previous Windows installation", "Left over from a Windows upgrade.",
               (("SystemDrive", "Windows.old"),), action="manual", preselect=False,
               note="Windows protects these files. Remove them in Settings > System > Storage > Temporary files."),
    JunkTarget("browser_cache", "Browser and app caches", "Browser caches",
               "Cached pages and scripts. Sign-ins, history and bookmarks are kept. Close the browser first.",
               tuple(root for cache in _CACHES for root in _profiles(cache))
               + tuple((*base, name) for base in _CHROMIUM for name in ("ShaderCache", "GrShaderCache"))
               + tuple(("LOCALAPPDATA", "Opera Software", name, cache) for name in ("Opera Stable", "Opera GX Stable") for cache in _CACHES)
               + (("LOCALAPPDATA", "Mozilla", "Firefox", "Profiles", "*", "cache2"),)),
    JunkTarget("app_caches", "Browser and app caches", "App caches", "Caches of Teams, Discord, Slack, VS Code and similar apps. Close the app first.",
               tuple((*base, cache) for base in _ELECTRON for cache in (*_CACHES, "CachedData"))),
    JunkTarget("store_app_cache", "Browser and app caches", "Store app temporary files", "Temporary folders of Microsoft Store apps.",
               (("LOCALAPPDATA", "Packages", "*", "AC", "Temp"), ("LOCALAPPDATA", "Packages", "*", "AC", "INetCache"),
                ("LOCALAPPDATA", "Packages", "*", "TempState")), min_age_hours=24),
    JunkTarget("web_app_data", "Browser and app caches", "Offline web app data", "Lets web apps open without internet. Sites download it again.",
               _profiles("Service Worker", "CacheStorage") + tuple((*base, "Service Worker", "CacheStorage") for base in _ELECTRON),
               preselect=False),
    JunkTarget("media_cache", "Browser and app caches", "Spotify streaming cache", "Songs you played recently. Spotify streams them again.",
               (("LOCALAPPDATA", "Spotify", "Data"),), preselect=False),
    JunkTarget("dev_caches", "Developer caches", "Package and build caches",
               "npm, pip, Yarn, NuGet, Cargo, Go, uv and Gradle downloads. Your next build downloads them again, which can be slow.",
               (("LOCALAPPDATA", "npm-cache"), ("APPDATA", "npm-cache"), ("LOCALAPPDATA", "pip", "Cache"), ("LOCALAPPDATA", "Yarn", "Cache"),
                ("LOCALAPPDATA", "NuGet", "v3-cache"), ("USERPROFILE", ".cargo", "registry", "cache"), ("LOCALAPPDATA", "go-build"),
                ("LOCALAPPDATA", "uv", "cache"), ("USERPROFILE", ".gradle", "caches")), preselect=False),
    JunkTarget("recent_items", "Privacy", "Recent files list", "Clears the list of recently opened files. The files themselves are not touched.",
               (("APPDATA", "Microsoft", "Windows", "Recent"),), module="protection",
               patterns=("*.lnk", "*.automaticDestinations-ms", "*.customDestinations-ms"), recursive=True, preselect=False),
    JunkTarget("browser_history", "Privacy", "Browsing history", "Pages you visited. Bookmarks and passwords are kept. Close the browser first.",
               _profiles(), module="protection",
               patterns=("History", "History-journal", "Visited Links", "Top Sites", "Top Sites-journal"), preselect=False),
    JunkTarget("browser_cookies", "Privacy", "Cookies", "You will be signed out of websites. Close the browser first.",
               _profiles("Network"), module="protection", patterns=("Cookies", "Cookies-journal"), preselect=False),
)
TARGETS = {target.id: target for target in JUNK_TARGETS}


@dataclass
class CareItem:
    id: str
    label: str
    path: str
    size_bytes: int
    file_count: int = 1
    modified_ts: float | None = None
    selected: bool = False
    action: str = "recycle"
    detail: str = ""
    keep: bool = False  # the copy of a duplicate that stays


@dataclass
class CareCategory:
    id: str
    module: str
    group: str
    label: str
    description: str
    note: str = ""
    review: bool = False
    needs_admin: bool = False
    size_bytes: int = 0
    items: list[CareItem] = field(default_factory=list)
    truncated: bool = False
    error: str = ""


@dataclass
class SmartScanResult:
    scan_id: str
    duration_seconds: float
    categories: list[CareCategory]
    inventory: dict[str, Any]
    # Every duplicate group, including copies beyond the display limit.
    duplicate_groups: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        del data["duplicate_groups"]
        return data


def _skip(st: os.stat_result) -> bool:
    return statmod.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _SKIP_ATTRIBUTES)


def _last_change(st: os.stat_result) -> float:
    """When a file arrived or changed. A file copied or unpacked just now can carry an old modified date."""
    return max(st.st_mtime, st.st_ctime)


def _expand(root: Root) -> list[str]:
    base = os.environ.get(root[0], "").strip()
    if not base:
        return []
    paths = [base + os.sep if base.endswith(":") else base]
    for part in root[1:]:
        if "*" not in part:
            paths = [os.path.join(path, part) for path in paths]
            continue
        found = []
        for path in paths:
            try:
                with os.scandir(path) as entries:
                    found += [e.path for e in entries if fnmatch.fnmatch(e.name.lower(), part.lower()) and e.is_dir(follow_symlinks=False)]
            except OSError:
                continue
        paths = found
    return paths


def target_roots(target: JunkTarget) -> list[str]:
    """Existing folders of a target that the safe cleaner would accept."""
    roots: dict[str, str] = {}
    for path in (os.path.abspath(p) for root in target.roots for p in _expand(root)):
        try:
            if not os.path.isdir(path) or _skip(os.lstat(path)):
                continue
        except OSError:
            continue
        # Pattern targets name exact files and never remove the folder, so the folder may be a profile.
        if target.action == "manual" or target.patterns or is_contents_only_dir(path) or not is_system_protected_path(path):
            roots.setdefault(os.path.normcase(path), path)
    return list(roots.values())


def matching_files(root: str, target: JunkTarget, cancel: CancelCheck | None = None) -> Iterator[tuple[str, int, float]]:
    """(path, size, modified) of files a pattern target covers. Links and cloud files are skipped."""
    cutoff = time.time() - target.min_age_hours * HOUR
    patterns = [pattern.lower() for pattern in target.patterns]
    stack = [root]
    while stack:
        if cancel and cancel():
            raise SmartScanCancelled()
        try:
            with os.scandir(stack.pop()) as entries:
                for entry in entries:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if _skip(st):
                        continue
                    if statmod.S_ISDIR(st.st_mode):
                        if target.recursive:
                            stack.append(entry.path)
                    elif _last_change(st) <= cutoff and any(fnmatch.fnmatch(entry.name.lower(), p) for p in patterns):
                        yield entry.path, st.st_size, st.st_mtime
        except OSError:
            continue


def _item_id(scan_id: str, *parts: str) -> str:
    return hashlib.sha256("\x1f".join((scan_id, *parts)).encode("utf-8", "surrogatepass")).hexdigest()[:20]


def _root_label(path: str) -> str:
    for name in ("LOCALAPPDATA", "APPDATA", "USERPROFILE", "SystemRoot", "ProgramData"):
        base = os.environ.get(name, "")
        if base and os.path.normcase(path).startswith(os.path.normcase(base) + os.sep):
            parts = [p for p in os.path.relpath(path, base).split(os.sep) if p != "User Data"]
            return " › ".join(parts if len(parts) < 5 else [*parts[:2], "…", *parts[-2:]])
    return path


def _children(folder: str) -> list[str]:
    try:
        with os.scandir(folder) as entries:
            return [entry.path for entry in entries if not _entry_is_link(entry)]
    except OSError:
        return []


def _measure(root: str, target: JunkTarget, cancel: CancelCheck | None) -> tuple[int, int]:
    """Bytes and files that cleaning this folder would move."""
    if target.action == "manual":
        return measure_path(root)[:2]
    if target.patterns:
        sizes = [size for _, size, _ in matching_files(root, target, cancel)]
        return sum(sizes), len(sizes)
    if target.min_age_hours or is_contents_only_dir(root):
        found = recycle_folder_contents(root, min_age_seconds=target.min_age_hours * HOUR or None, dry_run=True)
        return found["bytes"], found["moved"]
    if target.group == "Developer caches":
        # One of these can hold 100,000 small files, so several threads share it.
        parts = [root]
        for _ in range(3):
            parts = [child for part in parts for child in (_children(part) if os.path.isdir(part) else [part])]
        with ThreadPoolExecutor(12, thread_name_prefix="reconspace-care-measure") as pool:
            found = list(pool.map(measure_path, parts))
    else:
        found = [measure_path(root)]
    return (0, 0) if any(stateful for _, _, stateful in found) else (sum(f[0] for f in found), sum(f[1] for f in found))


def _scan_target(target: JunkTarget, scan_id: str, admin: bool, running: set[str], cancel: CancelCheck | None) -> CareCategory:
    category = CareCategory(
        target.id, target.module, target.group, target.label, target.description, target.note,
        review=not target.preselect, needs_admin=target.needs_admin and not admin,
    )
    for root in target_roots(target):
        if cancel and cancel():
            raise SmartScanCancelled()
        size, files = _measure(root, target, cancel)
        if not files:
            continue
        open_apps = [name.removesuffix(".exe").capitalize() for name in check_active_process_locks(root, running)]
        blocked = f"Close {', '.join(open_apps)} first, then scan again." if open_apps else "Needs administrator rights." if category.needs_admin else ""
        manual = target.action == "manual" or bool(blocked)
        category.items.append(CareItem(
            _item_id(scan_id, target.id, root), _root_label(root), root, size, files,
            selected=target.preselect and not manual, action="manual" if manual else "recycle", detail=blocked or target.note or ("Only " + ", ".join(target.patterns) if target.patterns else ""),
        ))
    return category


def clutter_roots() -> list[str]:
    profile = os.environ.get("USERPROFILE", "")
    paths = [os.path.join(profile, name) for name in CLUTTER_FOLDERS] if profile else []
    # Documents and Desktop are often moved to OneDrive or another drive.
    unique = {os.path.normcase(os.path.abspath(path)): path for path in (*paths, *redirected_shell_folders())}
    folders = [path for norm, path in unique.items() if not any(norm.startswith(other + os.sep) for other in unique)]
    return [path for path in folders if os.path.isdir(path) and not _is_link(path)]


def _user_files(cancel: CancelCheck | None) -> Iterator[tuple[str, os.stat_result]]:
    seen = 0
    stack = clutter_roots()
    while stack:
        if cancel and cancel():
            raise SmartScanCancelled()
        try:
            with os.scandir(stack.pop()) as entries:
                for entry in entries:
                    seen += 1
                    if seen > MAX_CLUTTER_FILES:
                        return
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if _skip(st):
                        continue
                    if statmod.S_ISDIR(st.st_mode):
                        # Files inside a project belong together; the full audit covers them.
                        if entry.name.lower() not in {"node_modules", ".git", "venv", ".venv", "__pycache__"} and not os.path.exists(os.path.join(entry.path, ".git")):
                            stack.append(entry.path)
                    elif os.path.splitext(entry.name)[1].lower() not in STATEFUL_EXTENSIONS:
                        yield entry.path, st
        except OSError:
            continue


def _scan_clutter(scan_id: str, cancel: CancelCheck | None) -> tuple[list[CareCategory], list[dict[str, Any]]]:
    def category(cid: str, label: str, description: str) -> CareCategory:
        return CareCategory(cid, "clutter", "My Clutter", label, description, review=True)

    large = category("large_old_files", "Large and old files", "Files over 100 MB, and files over 25 MB unchanged for a year.")
    installers = category("old_downloads", "Old downloads", "Installers and archives in Downloads older than 30 days.")
    copies = category("duplicates", "Duplicate files", "Files with identical content. One copy always stays.")
    now = time.time()
    downloads = os.path.normcase(os.path.join(os.environ.get("USERPROFILE", ""), "Downloads"))
    by_size: dict[int, list[str]] = {}
    stats: dict[str, tuple[int, float]] = {}
    for path, st in _user_files(cancel):
        name, size = os.path.basename(path), st.st_size
        age = int((now - _last_change(st)) / DAY)
        if size >= LARGE_FILE_MIN or (size >= OLD_FILE_MIN and age >= OLD_FILE_AGE_DAYS):
            large.items.append(CareItem(_item_id(scan_id, "large", path), name, path, size, modified_ts=st.st_mtime, detail=f"Unchanged for {age} days"))
        if os.path.normcase(os.path.dirname(path)) == downloads and os.path.splitext(name)[1].lower() in INSTALLER_EXTENSIONS and age >= DOWNLOAD_AGE_DAYS:
            installers.items.append(CareItem(_item_id(scan_id, "download", path), name, path, size, modified_ts=st.st_mtime, detail=f"Downloaded {age} days ago"))
        if size >= DUPLICATE_MIN:
            by_size.setdefault(size, []).append(path)
            stats[path] = size, st.st_mtime
    try:
        found, _ = find_duplicate_groups({size: paths for size, paths in by_size.items() if len(paths) > 1}, cancel=cancel)
    except DuplicateScanCancelled as exc:
        raise SmartScanCancelled() from exc
    groups = []
    for group in found:
        if not group.reclaimable_bytes:
            continue  # hard links: removing one frees nothing
        in_downloads = {path: os.path.normcase(path).startswith(downloads + os.sep) for path in group.paths}
        paths = sorted(group.paths, key=lambda p: (in_downloads[p], stats[p][1]))
        keep = paths[0]  # prefer a copy outside Downloads, then the oldest
        groups.append({"recommended_keep": keep, "paths": paths, "stats": {path: stats[path] for path in paths}})
        for path in paths:
            copies.items.append(CareItem(
                _item_id(scan_id, "copy", path), os.path.basename(path), path, stats[path][0], modified_ts=stats[path][1],
                detail="This copy stays" if path == keep else f"Same content as {keep}", keep=path == keep,
            ))
    for cat in (large, installers):
        cat.items.sort(key=lambda item: -item.size_bytes)
    return [large, installers, copies], groups


# The sections _inventory() reports on.
_HOST_MODULES = ("protection", "performance", "applications")


def _inventory() -> dict[str, Any]:
    """Quick host facts for the tiles."""
    jobs: dict[str, Callable[[], Any]] = {
        "startup_enabled": lambda: sum(item["enabled"] for item in startup.list_startup()),
        "apps": lambda: len(apps.list_apps()),
        "defender": carehost.defender_status,
        "permissions": carehost.privacy_permissions,
        "recycle_bin": recycle_bin_facts,
    }
    facts: dict[str, Any] = {}
    with ThreadPoolExecutor(len(jobs), thread_name_prefix="reconspace-care-host") as pool:
        futures = {name: pool.submit(job) for name, job in jobs.items()}
        for name, future in futures.items():
            try:
                facts[name] = future.result()
            except Exception:  # one missing Windows feature must not hide the rest
                facts[name] = None
    return facts


def _drop_overlaps(categories: list[CareCategory]) -> None:
    """Count a folder once, even when TEMP points at the Windows temp folder."""
    claimed: list[str] = []
    for category in categories:
        kept = []
        for item in category.items:
            path = os.path.normcase(item.path)
            if not any(path == other or path.startswith(other + os.sep) for other in claimed):
                kept.append(item)
        category.items = kept
        if category.id in TARGETS and not TARGETS[category.id].patterns:
            claimed += [os.path.normcase(item.path) for item in kept]


def run_smart_scan(progress: Callable[[dict[str, Any]], None] | None = None, cancel: CancelCheck | None = None) -> SmartScanResult:
    from .actions.safety import is_user_admin

    started = time.perf_counter()
    scan_id = uuid.uuid4().hex[:12]
    admin, running = is_user_admin(), running_process_names()
    pool = ThreadPoolExecutor(8, thread_name_prefix="reconspace-care")
    lock = threading.Lock()
    done = 0
    total = len(JUNK_TARGETS) + 2
    waiting = Counter(target.module for target in JUNK_TARGETS) + Counter(("clutter", *_HOST_MODULES))

    def submit(modules: tuple[str, ...], label: str, job: Callable[..., Any], *args: Any) -> Future:
        def finished(_: Future) -> None:
            nonlocal done
            with lock:
                done += 1
                waiting.subtract(modules)
                finished_modules = [name for name, left in waiting.items() if left <= 0]
                state = {"phase": "smart_scan", "done": done, "total": total, "detail": label, "finished": finished_modules}
            if progress:
                progress(state)

        future = pool.submit(job, *args)
        future.add_done_callback(finished)
        return future

    try:
        # The slowest jobs first, so they do not wait behind the quick ones.
        clutter = submit(("clutter",), "Large, old and duplicate files", _scan_clutter, scan_id, cancel)
        facts = submit(_HOST_MODULES, "Apps, startup and protection", _inventory)
        targets = {t.id: submit((t.module,), t.label, _scan_target, t, scan_id, admin, running, cancel) for t in JUNK_TARGETS}
        pending: set[Future] = {clutter, facts, *targets.values()}
        while pending:
            if cancel and cancel():
                raise SmartScanCancelled()
            _, pending = wait(pending, timeout=0.2)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    categories = []
    for target in JUNK_TARGETS:
        try:
            categories.append(targets[target.id].result())
        except OSError as exc:  # one unreadable folder must not fail the scan
            categories.append(CareCategory(target.id, target.module, target.group, target.label, target.description, error=str(exc)))
    _drop_overlaps(categories)
    clutter_categories, groups = clutter.result()
    for category in categories:
        category.items.sort(key=lambda item: -item.size_bytes)
    for category in (*categories, *clutter_categories):
        category.truncated = len(category.items) > MAX_ITEMS_PER_CATEGORY
        category.items = category.items[:MAX_ITEMS_PER_CATEGORY]
        category.size_bytes = sum(item.size_bytes for item in category.items if not item.keep)
    return SmartScanResult(scan_id, round(time.perf_counter() - started, 1), [*categories, *clutter_categories], facts.result(), groups)
