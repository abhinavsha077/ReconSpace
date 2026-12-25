"""Clean what the user picked after a Smart Scan.

* The browser sends item IDs only. Each must belong to the scan the server holds.
* Everything goes to the Recycle Bin through ``runner``. Nothing here deletes permanently.
* A personal file is moved only if it is unchanged since the scan.
* One copy of every duplicated file always stays, whichever list it was picked from.
"""

from __future__ import annotations

import os
from typing import Any, Callable

from . import history, smartcare
from .runner import (
    check_active_process_locks,
    clean_path,
    is_contents_only_dir,
    is_system_protected_path,
    protect_last_copies,
    query_recycle_bin,
    recycle_files,
    recycle_folder_contents,
    running_process_names,
)


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _unchanged(path: str, size: int, modified: float | None) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return st.st_size == size and (modified is None or abs(st.st_mtime - modified) <= 2)


def _user_file_problem(item: smartcare.CareItem) -> str:
    if not os.path.isfile(item.path):
        return "The file is no longer there."
    if not _unchanged(item.path, item.size_bytes, item.modified_ts):
        return "The file changed since the scan, so it was left alone."
    # Resolve links in parent folders: the real file must still be in one of the scanned folders.
    real = _norm(os.path.realpath(item.path))
    if not any(real.startswith(_norm(os.path.realpath(root)) + os.sep) for root in smartcare.clutter_roots()):
        return "The file is outside your personal folders, so it was left alone."
    return ""


def _clean_junk(category_id: str, path: str, running: set[str], dry_run: bool) -> dict[str, Any]:
    target = smartcare.TARGETS[category_id]
    if _norm(path) not in {_norm(root) for root in smartcare.target_roots(target)}:
        return {"status": "rejected", "detail": "No longer a known junk folder, so it was left alone."}
    if target.patterns:
        open_apps = check_active_process_locks(path, running)
        if open_apps:
            return {"status": "skipped", "detail": f"It is in use by {', '.join(open_apps)}."}
        found = recycle_files(((file, size) for file, size, _ in smartcare.matching_files(path, target)), dry_run=dry_run)
        left = len(found["failures"])
        return {
            "status": "recycled" if found["moved"] else "skipped", "moved_bytes": found["bytes"],
            "detail": f"Left {left:,} file(s) that are in use or protected." if left else "",
        }
    if target.min_age_hours and not is_contents_only_dir(path):
        if is_system_protected_path(path):
            return {"status": "rejected", "detail": "Windows needs this folder, so it was left alone."}
        found = recycle_folder_contents(path, min_age_seconds=target.min_age_hours * smartcare.HOUR, dry_run=dry_run)
        return {"status": "recycled" if found["moved"] else "skipped", "moved_bytes": found["bytes"], "detail": found["detail"]}
    outcome = clean_path(path, dry_run=dry_run, running=running)
    moved = outcome["status"] in {"SUCCESS_RECYCLED", "SIMULATED_RECYCLE"}
    return {"status": "recycled" if moved else "skipped", "moved_bytes": outcome["freed_bytes"], "detail": outcome["detail"]}


def clean_selected(
    scan: smartcare.SmartScanResult, item_ids: list[str], confirm: bool = False, dry_run: bool = False,
    progress: Callable[[list[str]], None] | None = None,
) -> dict[str, Any]:
    """Move the chosen items to the Recycle Bin and report what happened to each.

    ``progress`` is called with the IDs dealt with so far.
    """
    if confirm is not True and not dry_run:
        return {"ok": False, "error": "Cleaning needs explicit confirmation."}
    known = {item.id: (category, item) for category in scan.categories for item in category.items}
    running = running_process_names()
    rows: list[dict[str, Any]] = []
    files: dict[str, tuple[dict[str, Any], smartcare.CareItem]] = {}

    for item_id in dict.fromkeys(item_ids):
        if item_id not in known:
            rows.append({"id": item_id, "label": "Unknown item", "status": "rejected", "detail": "Not part of the current scan. Scan again."})
            continue
        category, item = known[item_id]
        row: dict[str, Any] = {"id": item.id, "label": f"{category.label}: {item.label}", "path": item.path, "status": "", "detail": "", "moved_bytes": 0}
        rows.append(row)
        if item.action != "recycle":
            row.update(status="skipped", detail=item.detail)
        elif item.keep:
            row.update(status="kept", detail="This copy stays.")
        elif category.id in smartcare.TARGETS:
            row.update(_clean_junk(category.id, item.path, running, dry_run))
            if progress:
                progress([r["id"] for r in rows])
        elif _norm(item.path) in files:
            row.update(status="skipped", detail="Already picked in another list.")
        else:
            problem = _user_file_problem(item)
            if problem:
                row.update(status="skipped", detail=problem)
            else:
                files[_norm(item.path)] = row, item

    if files:
        # A copy that changed since the scan is not a copy any more, so it cannot vouch for the others.
        groups = [
            {**group, "paths": [path for path in group["paths"] if _unchanged(path, *group["stats"][path])]} for group in scan.duplicate_groups
        ]
        allowed, held = protect_last_copies([item.path for _, item in files.values()], groups)
        for entry in held:
            files[_norm(entry["path"])][0].update(status="kept", detail="The last copy of this file, so it stays.")
        found = recycle_files([(path, files[_norm(path)][1].size_bytes) for path in allowed], dry_run=dry_run)
        for path in found["moved"]:
            row, item = files[_norm(path)]
            row.update(status="recycled", moved_bytes=item.size_bytes)
        for path, reason in found["failures"].items():
            files[_norm(path)][0].update(status="skipped", detail=reason)

    moved = sum(row.get("moved_bytes", 0) for row in rows)
    if moved and not dry_run:
        count = sum(row["status"] == "recycled" for row in rows)
        history.record("clean", f"Smart Care: {count} item{'' if count == 1 else 's'}", moved_bytes=moved)
    return {"ok": True, "dry_run": dry_run, "moved_bytes": moved, "items": rows, "recycle_bin": query_recycle_bin()}
