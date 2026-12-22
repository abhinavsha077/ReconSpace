"""Run the cleanup the user selected after a Smart Scan.

Safety model:

* The browser sends item ids only. Each id must belong to the scan the server
  holds, and each junk path is re-resolved from the server's own target list
  at clean time. A path that no longer matches is skipped.
* Junk (caches, temp, logs, dumps) is deleted for good, file by file, with
  the same age and pattern filters the scan used. Files in use are skipped.
  Links, junctions and cloud placeholders are never followed or opened.
* The user's own files (large/old, downloads, duplicates) go to the Recycle
  Bin, and only if the file is unchanged since the scan.
* A duplicate group always keeps at least one copy.
* Freed space is counted from files actually removed, not from estimates.
"""
from __future__ import annotations

import ctypes
import os
import shutil
import stat as statmod
import time
from typing import Any, Mapping

from . import smartcare
from .smartcare import (
    JUNK_TARGETS,
    SmartScanResult,
    _clutter_roots,
    iter_target_files,
    resolve_target_roots,
)

IS_WINDOWS = os.name == "nt"
_TARGETS = {t.id: t for t in JUNK_TARGETS}


def _norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(os.path.abspath(path)))


def _within(path: str, root: str) -> bool:
    p, r = _norm(path), _norm(root)
    return p == r or p.startswith(r.rstrip(os.sep) + os.sep)


def _remove_empty_dirs(root: str) -> None:
    """Remove now-empty sub-folders below ``root`` (never ``root`` itself, never through links)."""
    for dirpath, dirnames, _filenames in os.walk(root, topdown=False, followlinks=False):
        if _norm(dirpath) == _norm(root):
            continue
        try:
            st = os.lstat(dirpath)
            attrs = int(getattr(st, "st_file_attributes", 0) or 0)
            if statmod.S_ISLNK(st.st_mode) or attrs & smartcare.FILE_ATTRIBUTE_REPARSE_POINT:
                continue
            os.rmdir(dirpath)  # only succeeds when empty
        except OSError:
            continue


def _delete_file(path: str) -> tuple[bool, str]:
    try:
        st = os.lstat(path)
        if not statmod.S_ISREG(st.st_mode):
            return False, "not a regular file"
        try:
            os.remove(path)
        except PermissionError:
            # Read-only attribute is common for cache files; clear it and retry once.
            os.chmod(path, statmod.S_IWRITE | statmod.S_IREAD)
            os.remove(path)
        return True, ""
    except FileNotFoundError:
        return False, "already gone"
    except PermissionError:
        return False, "in use or access denied"
    except OSError as exc:
        return False, f"{type(exc).__name__}"


def _recycle_files(paths: list[str], env: Mapping[str, str]) -> dict[str, str]:
    """Move files to the Recycle Bin. Returns {path: error} for failures."""
    failures: dict[str, str] = {}
    if not paths:
        return failures
    if IS_WINDOWS:
        from .runner import FO_DELETE, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, SHFILEOPSTRUCTW

        # One call per file keeps failures attributable; SHFileOperation is fast.
        for path in paths:
            op = SHFILEOPSTRUCTW()
            op.hwnd = None
            op.wFunc = FO_DELETE
            op.pFrom = os.path.abspath(path) + "\x00\x00"
            op.pTo = None
            op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
            try:
                rc = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
            except Exception as exc:  # pragma: no cover - Windows only
                failures[path] = f"{type(exc).__name__}: {exc}"
                continue
            if rc != 0 or op.fAnyOperationsAborted or os.path.exists(path):
                failures[path] = f"Recycle Bin refused the file (code {rc})"
        return failures
    fake = smartcare._env_lookup(env, "RECONSPACE_FAKE_RECYCLE_BIN")
    if not fake:
        return {p: "Recycle Bin is only available on Windows" for p in paths}
    os.makedirs(fake, exist_ok=True)
    for path in paths:
        try:
            dest = os.path.join(fake, f"{time.time_ns()}-{os.path.basename(path)}")
            shutil.move(path, dest)
        except OSError as exc:
            failures[path] = str(exc)
    return failures


def empty_recycle_bin(env: Mapping[str, str] | None = None) -> tuple[bool, int, str]:
    size, _count = smartcare.recycle_bin_size(env)
    if IS_WINDOWS:
        SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND = 0x1, 0x2, 0x4
        try:
            rc = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND)
        except Exception as exc:  # pragma: no cover - Windows only
            return False, 0, f"{type(exc).__name__}: {exc}"
        after, _ = smartcare.recycle_bin_size(env)
        # S_OK, or E_UNEXPECTED when the bin was already empty.
        if rc not in (0, -2147418113) and after:
            return False, max(0, size - after), f"Windows could not empty the Recycle Bin (code {rc})."
        return True, max(0, size - after), ""
    fake = smartcare._env_lookup(env or {}, "RECONSPACE_FAKE_RECYCLE_BIN")
    if not fake or not os.path.isdir(fake):
        return False, 0, "Recycle Bin is only available on Windows"
    for entry in os.scandir(fake):
        try:
            if entry.is_dir(follow_symlinks=False):
                shutil.rmtree(entry.path)
            else:
                os.remove(entry.path)
        except OSError:
            pass
    after, _ = smartcare.recycle_bin_size(env)
    return True, max(0, size - after), ""


def clean_selected(
    scan: SmartScanResult,
    item_ids: list[str],
    env: Mapping[str, str] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    env = dict(env or smartcare.default_environment())
    wanted = set(item_ids or [])
    items = {it.id: (cat, it) for cat in scan.categories for it in cat.items}
    results: list[dict[str, Any]] = []
    freed = 0
    recycled = 0
    skipped_total = 0
    now = time.time()

    for item_id in sorted(wanted - set(items)):
        results.append({"id": item_id, "status": "rejected", "detail": "Not part of the current scan. Run Smart Scan again."})

    # Duplicate groups must keep at least one copy, whatever was selected.
    dup_groups: dict[str, list[str]] = {}
    for item_id in wanted & set(items):
        cat, it = items[item_id]
        if it.group:
            dup_groups.setdefault(it.group, []).append(item_id)
    blocked_dupes: set[str] = set()
    for gid, chosen in dup_groups.items():
        members = [it for cat in scan.categories for it in cat.items if it.group == gid]
        if len(chosen) >= len(members):
            keep = next((it.id for it in members if it.keep), members[0].id)
            blocked_dupes.add(keep)

    clutter_roots = _clutter_roots(env)
    recycle_queue: list[tuple[Any, Any]] = []

    for item_id in [i for i in item_ids if i in items]:
        cat, it = items[item_id]
        row: dict[str, Any] = {"id": it.id, "category": cat.id, "label": it.label, "path": it.path,
                               "freed_bytes": 0, "deleted_files": 0, "skipped_files": 0}
        if it.id in blocked_dupes:
            row.update(status="kept", detail="Kept so at least one copy of this file remains.")
            results.append(row)
            continue
        if it.action == "manual":
            row.update(status="manual", detail=it.detail or "Windows protects these files. Remove them from Windows Settings > Storage.")
            results.append(row)
            continue
        if it.action == "empty_recycle_bin":
            if dry_run:
                row.update(status="would_empty", freed_bytes=it.size_bytes)
            else:
                ok, gained, err = empty_recycle_bin(env)
                row.update(status="done" if ok else "failed", freed_bytes=gained, detail=err)
                freed += gained
            results.append(row)
            continue
        if it.action == "recycle":
            # User files: must still be inside a clutter folder and unchanged.
            try:
                st = os.lstat(it.path)
            except OSError:
                row.update(status="skipped", detail="File is no longer there.")
                results.append(row)
                continue
            if not statmod.S_ISREG(st.st_mode) or not any(_within(it.path, r) for r in clutter_roots):
                row.update(status="rejected", detail="Outside your user folders; not touched.")
                results.append(row)
                continue
            if int(st.st_size) != int(it.size_bytes) or (it.modified_ts and abs(float(st.st_mtime) - float(it.modified_ts)) > 2):
                row.update(status="skipped", detail="File changed since the scan; not touched.")
                results.append(row)
                continue
            recycle_queue.append((row, it))
            continue
        # Junk deletion.
        target = _TARGETS.get(cat.id)
        if target is None or target.action != "delete":
            row.update(status="rejected", detail="Unknown cleanup category.")
            results.append(row)
            continue
        roots = resolve_target_roots(target, env)
        if not any(_norm(r) == _norm(it.path) for r in roots):
            row.update(status="rejected", detail="Location no longer matches a known junk folder; not touched.")
            results.append(row)
            continue
        deleted = 0
        gained = 0
        skipped = 0
        for path, size, _mtime in list(iter_target_files(it.path, target, now=now)):
            if size < 0:
                skipped += 1
                continue
            if dry_run:
                deleted += 1
                gained += size
                continue
            ok, _why = _delete_file(path)
            if ok:
                deleted += 1
                gained += size
            else:
                skipped += 1
        if not dry_run and target.recursive and target.patterns == ("*",):
            _remove_empty_dirs(it.path)
        freed += gained
        skipped_total += skipped
        status = ("would_delete" if dry_run else "done") if deleted or not skipped else "skipped"
        detail = ""
        if skipped:
            detail = f"{skipped} file(s) were in use or protected and were left in place."
        row.update(status=status, freed_bytes=gained, deleted_files=deleted, skipped_files=skipped, detail=detail)
        results.append(row)

    if recycle_queue:
        paths = [it.path for _row, it in recycle_queue]
        failures = {} if dry_run else _recycle_files(paths, env)
        for row, it in recycle_queue:
            if it.path in failures:
                row.update(status="failed", detail=failures[it.path])
            else:
                row.update(status="would_recycle" if dry_run else "recycled", recycled_bytes=it.size_bytes, deleted_files=1)
                recycled += it.size_bytes
            results.append(row)

    return {
        "ok": True,
        "dry_run": dry_run,
        "scan_id": scan.scan_id,
        "freed_bytes": freed,
        "recycled_bytes": recycled,
        "skipped_files": skipped_total,
        "items": results,
        "finished_at": time.time(),
        "note": ("Recycled files still use disk space until you empty the Recycle Bin." if recycled else ""),
    }
