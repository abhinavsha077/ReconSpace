from __future__ import annotations

import heapq
import os
import shutil
import stat as statmod
import struct
import time
import threading
from collections import defaultdict, deque
from concurrent.futures import Future, ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterator

from .models import AgeBucket, DirectoryRecord, ExtensionSummary, FileRecord, ScanStats
from .sizeutil import allocated_size
from . import mft
from .actions.safety import is_user_admin
from .storage_media import is_mechanical

ProgressCallback = Callable[[dict], None]
CancelCallback = Callable[[], bool]


# Files in these classes can be enormous, actively changing, or represent unique
# lab/VM state. ReconSpace still inventories them, but standard/deep profiles do
# not content-hash them unless the user explicitly opts into stateful hashing.
STATEFUL_HASH_EXTENSIONS = {
    ".vhd", ".vhdx", ".avhdx", ".vdi", ".vmdk", ".qcow2", ".vmem", ".vmsn", ".vmss", ".sav",
    ".e01", ".aff4", ".raw", ".dd", ".ad1", ".dmp", ".mdmp",
}

PROJECT_MARKER_NAMES = {
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "pyproject.toml", "requirements.txt", "pipfile", "poetry.lock",
    "cargo.toml", "cargo.lock", "pom.xml", "build.gradle", "build.gradle.kts",
    "settings.gradle", "settings.gradle.kts", "go.mod", "go.sum", "composer.json",
    "gemfile", "pubspec.yaml", "dockerfile", "docker-compose.yml", "docker-compose.yaml",
    "compose.yml", "compose.yaml", "vagrantfile", ".gitmodules", "cmakelists.txt",
}
PROJECT_MARKER_EXTENSIONS = {".sln", ".csproj", ".fsproj", ".vbproj", ".vcxproj"}
PROJECT_MARKER_DIR_NAMES = {".git", "projectsettings"}

AGE_BUCKET_ORDER = ["<7d", "7-30d", "30-90d", "90-365d", "1-2y", ">2y", "unknown"]

# Windows file attribute values. They are defined here instead of depending on a
# particular Python build exposing every newer Cloud Files constant.
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_SPARSE_FILE = 0x00000200
FILE_ATTRIBUTE_COMPRESSED = 0x00000800
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000


class ScanCancelled(RuntimeError):
    pass


@dataclass(slots=True)
class ScanConfig:
    root: str = "C:\\"
    top_files: int = 300
    top_directories: int = 300
    duplicate_min_bytes: int = 64 * 1024 * 1024
    duplicate_max_bytes: int | None = 32 * 1024 * 1024 * 1024
    hash_stateful_files: bool = False
    interesting_file_min_bytes: int = 16 * 1024 * 1024
    max_interesting_files: int = 10000
    progress_every_files: int = 4000
    max_errors: int = 500
    collect_project_markers: bool = True
    excluded_paths: tuple[str, ...] = ()


@dataclass(slots=True)
class ScanInventory:
    stats: ScanStats
    top_files: list[FileRecord]
    top_directories: list[DirectoryRecord]
    directory_sizes: dict[str, int]
    directory_direct_sizes: dict[str, int]
    directory_mtimes: dict[str, float | None]
    duplicate_candidates: dict[int, list[str]]
    interesting_files: list[FileRecord]
    extension_summary: list[ExtensionSummary]
    age_summary: list[AgeBucket]
    project_markers: dict[str, list[str]]
    directory_file_counts: dict[str, int] = field(default_factory=dict)
    excluded_paths: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _norm(path: str) -> str:
    cleaned = str(path or "").strip().strip('"').strip("'").strip()
    if len(cleaned) == 2 and cleaned[0].isalpha() and cleaned[1] == ":":
        cleaned += "\\"
    expanded = os.path.expandvars(os.path.expanduser(cleaned))
    return os.path.normcase(os.path.normpath(os.path.abspath(expanded)))


def _has_attr(attrs: int, flag: int) -> bool:
    return bool(attrs & flag)


def _push_largest(heap: list, limit: int, key: int, serial: int, value) -> None:
    if limit <= 0:
        return
    item = (key, serial, value)
    if len(heap) < limit:
        heapq.heappush(heap, item)
    elif key > heap[0][0]:
        heapq.heapreplace(heap, item)


def _file_identity(st: os.stat_result) -> str:
    """Stable ID shared by NTFS hard-link aliases. Needs a full os.stat result."""
    ino = int(getattr(st, "st_ino", 0) or 0)
    dev = int(getattr(st, "st_dev", 0) or 0)
    return f"{dev}:{ino}" if ino else ""


def hydrate_physical(record: FileRecord) -> None:
    """Fill in hard-link count, identity and size on disk for one retained file.

    Directory listings on Windows never carry link counts or file IDs, so these need one
    metadata open per file. Doing it only for files that end up in the report avoids
    tens of thousands of random reads on a hard disk.
    """
    if record.allocated_bytes is not None or record.is_offline:
        return
    try:
        st = os.stat(record.path, follow_symlinks=False)
    except (OSError, ValueError):
        return
    record.link_count = max(record.link_count, int(st.st_nlink or 1))
    record.file_identity = record.file_identity or _file_identity(st)
    record.allocated_bytes = allocated_size(record.path, record.size_bytes)


def _hash_eligible(attrs: int, ext: str, size: int, config: ScanConfig) -> bool:
    # Opening a cloud placeholder for content can hydrate/download it. A read-only
    # audit must avoid causing that side effect, so metadata-only inventory is used.
    cloudish = any(_has_attr(attrs, f) for f in (
        FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_OFFLINE,
        FILE_ATTRIBUTE_RECALL_ON_OPEN,
        FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
    ))
    if cloudish:
        return False
    if config.duplicate_max_bytes is not None and size > config.duplicate_max_bytes:
        return False
    if not config.hash_stateful_files and ext in STATEFUL_HASH_EXTENSIONS:
        return False
    return True


def _list_directories(paths: list[str], stop: threading.Event) -> list[tuple[str, list[tuple[os.DirEntry, Any]], OSError | None]]:
    """List folders on a worker thread. Entries carry their stat result, or the error reading it."""
    output = []
    for path in paths:
        entries: list[tuple[os.DirEntry, Any]] = []
        error: OSError | None = None
        try:
            with os.scandir(path) as listing:
                for index, entry in enumerate(listing):
                    if not index % 512 and stop.is_set():
                        return output
                    try:
                        entries.append((entry, entry.stat(follow_symlinks=False)))
                    except OSError as exc:
                        entries.append((entry, exc))
        except OSError as exc:
            error = exc
        output.append((path, entries, error))
    return output


def _walk(stack: list[str], workers: int, check_cancel: Callable[[], None]) -> Iterator[tuple[str, list[tuple[os.DirEntry, Any]], OSError | None]]:
    """Yield listed folders while the caller pushes newly found subfolders onto ``stack``.

    Windows spends most of a scan opening folders, and Python releases its lock for that,
    so a few threads cut the total time by more than half.
    """
    stop = threading.Event()
    pool = ThreadPoolExecutor(workers, thread_name_prefix="reconspace-scan")
    pending: deque[Future] = deque()
    try:
        while stack or pending:
            while stack and len(pending) < workers * 3:
                # Small batches while the tree is opening up, larger ones once there is plenty to do.
                take = max(1, min(16, len(stack) // workers))
                batch = stack[-take:]
                del stack[-take:]
                pending.append(pool.submit(_list_directories, batch, stop))
            while True:
                check_cancel()
                try:
                    listed = pending[0].result(timeout=0.2)
                    break
                except FutureTimeout:
                    continue
            pending.popleft()
            yield from listed
    finally:
        stop.set()
        pool.shutdown(wait=True, cancel_futures=True)


def _load_file_table(root: str, progress: ProgressCallback | None, check_cancel: Callable[[], None]) -> mft.FileTable | None:
    """Read the drive's file table, or return None so the folders are walked instead."""
    def tick(files: int, done: int) -> None:
        check_cancel()
        if progress:
            progress({
                "phase": "filesystem", "path": f"{root} file table ({done // (1024 * 1024):,} MB read)", "files_seen": files,
                "directories_seen": 0, "bytes_seen": 0, "access_denied": 0, "stat_errors": 0,
            })
    try:
        return mft.load(root, tick)
    except (OSError, ValueError, IndexError, struct.error, MemoryError):
        return None


def scan_filesystem(
    config: ScanConfig,
    progress: ProgressCallback | None = None,
    cancel: CancelCallback | None = None,
) -> ScanInventory:
    root = _norm(config.root)
    if not os.path.exists(root):
        raise FileNotFoundError(f"scan root does not exist: {root}")
    if not os.path.isdir(root):
        raise NotADirectoryError(f"scan root is not a directory: {root}")

    started_perf = time.perf_counter()
    stats = ScanStats(root=root, started_at=_now_iso())
    try:
        usage = shutil.disk_usage(root)
        stats.filesystem_total_bytes = int(usage.total)
        stats.filesystem_used_bytes = int(usage.used)
        stats.filesystem_free_bytes = int(usage.free)
    except OSError:
        pass

    direct_sizes: dict[str, int] = {root: 0}
    file_counts: dict[str, int] = {root: 0}
    dir_mtimes: dict[str, float | None] = {root: None}
    parent_map: dict[str, str] = {}
    duplicate_candidates: dict[int, list[str]] = defaultdict(list)
    interesting_heap: list[tuple[int, int, FileRecord]] = []
    extension_counts: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    age_counts: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    project_markers: dict[str, list[str]] = defaultdict(list)
    top_file_heap: list[tuple[int, int, FileRecord]] = []
    errors: list[str] = []
    excluded_seen: list[str] = []
    hardlink_seen: set[str] = set()
    serial = 0

    excluded_list: list[str] = []
    for raw in config.excluded_paths:
        if not raw:
            continue
        ex = _norm(raw)
        try:
            common = os.path.commonpath([root, ex])
        except ValueError:
            common = ""
        if common != root or ex == root:
            raise ValueError(f"excluded path must be a strict descendant of scan root: {ex}")
        excluded_list.append(ex)
    excluded_norm = tuple(excluded_list)

    def is_excluded(path: str) -> bool:
        if not excluded_norm:
            return False
        norm = os.path.normcase(path)
        return any(norm == ex or norm.startswith(ex.rstrip(os.sep) + os.sep) for ex in excluded_norm)

    # The loop below runs once per file, often millions of times. Anything that can wait
    # until a file proves interesting does, and lookups are bound to locals.
    now = time.time()
    day = 86400.0
    age_limits = [(now - days * day, label) for days, label in ((7, "<7d"), (30, "7-30d"), (90, "30-90d"), (365, "90-365d"), (730, "1-2y"))]
    cloud_flags = FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
    top_limit, dup_min, keep_min = config.top_files, config.duplicate_min_bytes, config.interesting_file_min_bytes
    want_markers = config.collect_project_markers
    is_dir, is_reg = statmod.S_ISDIR, statmod.S_ISREG
    top_floor = 0 if top_limit > 0 else float("inf")  # smallest size that can still enter the top list

    def add_marker(directory: str, marker: str) -> None:
        markers = project_markers[directory]
        if marker not in markers and len(markers) < 24:
            markers.append(marker)

    stack: list[str] = [root]
    next_progress = config.progress_every_files
    files_seen = bytes_seen = 0
    entries_since_cancel_check = 0

    def check_cancel() -> None:
        if cancel and cancel():
            stats.scan_cancelled = True
            raise ScanCancelled("Scan cancelled by user")

    # Solid-state drives are limited by Python, hard disks by seeking: there, a longer queue
    # lets the disk serve requests in a better order (about a quarter faster when measured).
    hard_disk = is_mechanical(root) is True
    whole_hard_disk = hard_disk and os.path.splitdrive(root)[1] == os.sep
    table = _load_file_table(root, progress, check_cancel) if whole_hard_disk and is_user_admin() else None
    # Shown while scanning, so people know the faster way exists.
    slow_disk = whole_hard_disk and not is_user_admin()
    stats.scan_method = "file table" if table else "folders"
    listing = table.walk(stack) if table else _walk(stack, 16 if hard_disk else 4, check_cancel)
    for directory, entries, listing_error in listing:
        stats.directories_seen += 1
        direct_bytes = 0
        files_before = files_seen
        if directory == root:
            try:
                dir_mtimes[root] = os.stat(root, follow_symlinks=False).st_mtime
            except OSError:
                pass
        try:
            if entries:
                for entry, st in entries:
                    entries_since_cancel_check += 1
                    if entries_since_cancel_check >= 512:
                        entries_since_cancel_check = 0
                        check_cancel()
                    try:
                        if isinstance(st, OSError):
                            raise st
                        mode = st.st_mode
                        attrs = getattr(st, "st_file_attributes", 0)
                        is_reparse = bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
                        name = entry.name

                        if is_dir(mode):
                            # Directory reparse points/junctions can cycle or alias a
                            # tree. Record coverage impact and never traverse them.
                            if is_reparse or entry.is_symlink():
                                stats.reparse_points_skipped += 1
                                continue
                            child = entry.path
                            if want_markers and name.lower() in PROJECT_MARKER_DIR_NAMES:
                                add_marker(directory, name + "/")
                            if is_excluded(child):
                                if len(excluded_seen) < config.max_errors:
                                    excluded_seen.append(child)
                                continue
                            if child not in direct_sizes:
                                direct_sizes[child] = 0
                                file_counts[child] = 0
                                dir_mtimes[child] = st.st_mtime
                                parent_map[child] = directory
                                stack.append(child)
                            continue

                        # Symlinks/special devices are not opened or counted as file
                        # content. Reparse regular files (notably cloud placeholders)
                        # are counted by metadata but never content-hashed.
                        if not is_reg(mode):
                            if is_reparse or entry.is_symlink():
                                stats.reparse_points_skipped += 1
                            continue

                        size = st.st_size
                        files_seen += 1
                        bytes_seen += size
                        direct_bytes += size

                        dot = name.rfind(".")
                        ext = name[dot:].lower() if dot > 0 else ""
                        counts = extension_counts[ext or "(no extension)"]
                        counts[0] += 1
                        counts[1] += size
                        modified = st.st_mtime
                        if not modified:
                            age_key = "unknown"
                        else:
                            age_key = ">2y"
                            for limit, label in age_limits:
                                if modified > limit:
                                    age_key = label
                                    break
                        counts = age_counts[age_key]
                        counts[0] += 1
                        counts[1] += size

                        offline = bool(attrs & cloud_flags)
                        if offline:
                            stats.cloud_or_offline_files += 1
                        if is_reparse:
                            stats.reparse_files_counted += 1

                        # POSIX listings carry link counts; Windows ones report zero.
                        links = st.st_nlink or 1
                        identity = ""
                        if links > 1:
                            identity = _file_identity(st)
                            if identity in hardlink_seen:
                                stats.hardlink_aliases_seen += 1
                                stats.hardlink_duplicate_logical_bytes += size
                            elif identity:
                                hardlink_seen.add(identity)

                        if size > top_floor or size >= keep_min or size >= dup_min or (top_limit > 0 and len(top_file_heap) < top_limit):
                            eligible = _hash_eligible(attrs, ext, size, config)
                            blocks = getattr(st, "st_blocks", None)
                            rec = FileRecord(
                                path=entry.path,
                                size_bytes=size,
                                modified_ts=modified,
                                created_ts=float(getattr(st, "st_birthtime", 0.0) or st.st_ctime or 0.0) or None,
                                extension=ext,
                                file_identity=identity,
                                link_count=links,
                                allocated_bytes=blocks * 512 if isinstance(blocks, int) and blocks >= 0 else None,
                                file_attributes=attrs,
                                is_reparse=is_reparse,
                                is_offline=offline,
                                is_sparse=bool(attrs & FILE_ATTRIBUTE_SPARSE_FILE),
                                is_compressed=bool(attrs & FILE_ATTRIBUTE_COMPRESSED),
                                content_hash_eligible=eligible,
                            )
                            serial += 1
                            _push_largest(top_file_heap, top_limit, size, serial, rec)
                            if len(top_file_heap) == top_limit and top_limit > 0:
                                top_floor = top_file_heap[0][0]
                            if size >= dup_min:
                                if eligible:
                                    duplicate_candidates[size].append(entry.path)
                                else:
                                    stats.duplicate_hash_policy_skipped_files += 1
                                    stats.duplicate_hash_policy_skipped_bytes += size
                            # Retain a bounded set of *all* large files, not only a hard-coded
                            # extension allowlist, so rule packs can match any extension.
                            if size >= keep_min:
                                stats.metadata_candidate_files_seen += 1
                                _push_largest(interesting_heap, config.max_interesting_files, size, serial, rec)

                        if want_markers and (ext in PROJECT_MARKER_EXTENSIONS or name.lower() in PROJECT_MARKER_NAMES):
                            add_marker(directory, name)

                        if files_seen >= next_progress:
                            next_progress = files_seen + config.progress_every_files
                            stats.files_seen, stats.bytes_seen = files_seen, bytes_seen
                            if progress:
                                progress({
                                    "phase": "filesystem",
                                    "path": directory,
                                    "files_seen": files_seen,
                                    "directories_seen": stats.directories_seen,
                                    "bytes_seen": bytes_seen,
                                    "slow_disk": slow_disk,
                                    "access_denied": stats.access_denied,
                                    "stat_errors": stats.stat_errors,
                                })
                    except PermissionError:
                        stats.access_denied += 1
                    except OSError as exc:
                        stats.stat_errors += 1
                        if len(errors) < config.max_errors:
                            errors.append(f"{entry.path}: {type(exc).__name__}: {exc}")
            if listing_error is not None:
                raise listing_error
        except PermissionError:
            stats.access_denied += 1
            if len(errors) < config.max_errors:
                errors.append(f"{directory}: PermissionError")
        except OSError as exc:
            stats.stat_errors += 1
            if len(errors) < config.max_errors:
                errors.append(f"{directory}: {type(exc).__name__}: {exc}")
        direct_sizes[directory] += direct_bytes
        file_counts[directory] += files_seen - files_before
    stats.files_seen, stats.bytes_seen = files_seen, bytes_seen

    # Bottom-up logical namespace aggregation. Hard links can cause the same NTFS
    # file instance to appear in multiple paths; we deliberately do not assign its
    # physical bytes to an arbitrary directory. The report exposes this caveat and
    # global hard-link alias metrics instead.
    aggregate_sizes = dict(direct_sizes)
    # Parents are always recorded before their children, so reverse order is bottom-up.
    for directory, parent in reversed(parent_map.items()):
        aggregate_sizes[parent] += aggregate_sizes[directory]
        file_counts[parent] += file_counts[directory]

    top_dirs_heap: list[tuple[int, int, DirectoryRecord]] = []
    for directory, size in aggregate_sizes.items():
        serial += 1
        _push_largest(
            top_dirs_heap,
            config.top_directories,
            size,
            serial,
            DirectoryRecord(
                path=directory,
                size_bytes=size,
                direct_size_bytes=direct_sizes.get(directory, 0),
                modified_ts=dir_mtimes.get(directory),
            ),
        )

    top_files = [x[2] for x in sorted(top_file_heap, key=lambda x: x[0], reverse=True)]
    interesting_files = [x[2] for x in sorted(interesting_heap, key=lambda x: x[0], reverse=True)]
    stats.metadata_candidate_files_retained = len(interesting_files)
    stats.metadata_candidate_files_omitted = max(0, stats.metadata_candidate_files_seen - len(interesting_files))
    # Size on disk and link counts cost one metadata open per file, so only listed files
    # get them here. Other retained files are filled in if a finding needs them.
    for rec in top_files:
        check_cancel()
        hydrate_physical(rec)
        if os.name == "nt" and rec.link_count > 1 and rec.file_identity:
            if rec.file_identity in hardlink_seen:
                stats.hardlink_aliases_seen += 1
                stats.hardlink_duplicate_logical_bytes += rec.size_bytes
            hardlink_seen.add(rec.file_identity)
        if os.name != "nt" and rec.size_bytes > 0 and isinstance(rec.allocated_bytes, int) and rec.allocated_bytes < rec.size_bytes:
            rec.is_sparse = True
    top_directories = [x[2] for x in sorted(top_dirs_heap, key=lambda x: x[0], reverse=True)]
    duplicate_candidates = {k: v for k, v in duplicate_candidates.items() if len(v) > 1}

    ext_summary = [
        ExtensionSummary(extension=ext, files=vals[0], bytes=vals[1])
        for ext, vals in extension_counts.items()
    ]
    ext_summary.sort(key=lambda x: x.bytes, reverse=True)

    age_summary = [
        AgeBucket(bucket=bucket, files=age_counts[bucket][0], bytes=age_counts[bucket][1])
        for bucket in AGE_BUCKET_ORDER if bucket in age_counts
    ]

    stats.finished_at = _now_iso()
    stats.duration_seconds = round(time.perf_counter() - started_perf, 3)
    if stats.duration_seconds > 0:
        stats.scan_rate_files_per_second = round(stats.files_seen / stats.duration_seconds, 1)

    if progress:
        progress({
            "phase": "filesystem_done",
            "files_seen": stats.files_seen,
            "directories_seen": stats.directories_seen,
            "bytes_seen": stats.bytes_seen,
            "access_denied": stats.access_denied,
            "stat_errors": stats.stat_errors,
        })

    return ScanInventory(
        stats=stats,
        top_files=top_files,
        top_directories=top_directories,
        directory_sizes=aggregate_sizes,
        directory_direct_sizes=direct_sizes,
        directory_mtimes=dir_mtimes,
        duplicate_candidates=duplicate_candidates,
        interesting_files=interesting_files,
        extension_summary=ext_summary,
        age_summary=age_summary,
        project_markers=dict(project_markers),
        directory_file_counts=file_counts,
        excluded_paths=excluded_seen,
        errors=errors,
    )
