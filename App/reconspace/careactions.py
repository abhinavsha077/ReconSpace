"""Clean what the user picked after a Smart Scan.

* The browser sends item IDs only. Each must belong to the scan the server holds.
* Everything goes to the Recycle Bin through ``runner``. Nothing here deletes permanently.
* A personal file is moved only if it is unchanged since the scan.
* One copy of every duplicated file always stays, whichever list it was picked from.
"""

from __future__ import annotations

import os
import time
from typing import Any, Callable

from . import closeapps, coverage, history, keeplist, removedapps, shortcuts, smartcare
from .actions.safety import is_user_admin
from .runner import (
    clean_path,
    is_contents_only_dir,
    is_system_protected_path,
    protect_last_copies,
    query_recycle_bin,
    recording,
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
    place = next((place for place in smartcare.target_places(target) if _norm(place.path) == _norm(path)), None)
    if place is None:
        return {"status": "rejected", "detail": "No longer a known junk folder, so it was left alone."}
    open_apps = smartcare.programs_open(place, running)
    if open_apps:
        return {"status": "skipped", "detail": f"It is in use by {', '.join(map(coverage.program_name, open_apps))}."}
    if target.patterns:
        found = recycle_files(((file, size) for file, size, _ in smartcare.matching_files(path, target)), dry_run=dry_run)
        left = len(found["failures"])
        return {
            "status": "recycled" if found["moved"] else "skipped", "moved_bytes": found["bytes"],
            "detail": f"Left {left:,} file(s) that are in use or protected." if left else "",
        }
    if place.min_age_hours and not is_contents_only_dir(path):
        if is_system_protected_path(path):
            return {"status": "rejected", "detail": "Windows needs this folder, so it was left alone."}
        found = recycle_folder_contents(path, min_age_seconds=place.min_age_hours * smartcare.HOUR, dry_run=dry_run)
        return {"status": "recycled" if found["moved"] else "skipped", "moved_bytes": found["bytes"], "detail": found["detail"]}
    outcome = clean_path(path, dry_run=dry_run, running=running)
    moved = outcome["status"] in {"SUCCESS_RECYCLED", "SIMULATED_RECYCLE"}
    return {"status": "recycled" if moved else "skipped", "moved_bytes": outcome["freed_bytes"], "detail": outcome["detail"]}


def _clean_leftover(path: str, running: set[str], dry_run: bool) -> dict[str, Any]:
    """Move one leftover folder, if its app is still gone."""
    if _norm(path) not in {_norm(found["path"]) for found in removedapps.folders(running)}:
        return {"status": "skipped", "detail": "An app may use this folder again, so it was left alone."}
    outcome = clean_path(path, dry_run=dry_run, running=running)
    moved = outcome["status"] in {"SUCCESS_RECYCLED", "SIMULATED_RECYCLE"}
    return {"status": "recycled" if moved else "skipped", "moved_bytes": outcome["freed_bytes"], "detail": outcome["detail"]}


def _clean_shortcut(item: smartcare.CareItem, dry_run: bool) -> dict[str, Any]:
    """Move one shortcut, if it still leads nowhere."""
    folders = [_norm(os.path.realpath(folder)) for folder in shortcuts.folders(is_user_admin())]
    real = _norm(os.path.realpath(item.path))
    if not any(real.startswith(folder + os.sep) for folder in folders) or not _unchanged(item.path, item.size_bytes, item.modified_ts):
        return {"status": "skipped", "detail": "The shortcut changed since the scan, so it was left alone."}
    if not shortcuts.is_broken(item.path, shortcuts.read(item.path)):
        return {"status": "skipped", "detail": "The shortcut works again, so it was left alone."}
    found = recycle_files([(item.path, item.size_bytes)], dry_run=dry_run)
    return {"status": "recycled" if found["moved"] else "skipped", "moved_bytes": found["bytes"], "detail": next(iter(found["failures"].values()), "")}


def close_apps(scan: smartcare.SmartScanResult, programs: list[str], confirm: bool = False) -> dict[str, Any]:
    """Ask apps that hold scanned caches to close, then offer those caches."""
    waiting = {name for category in scan.categories for item in category.items for name in item.blocked_by}
    if not programs or not set(programs) <= waiting:
        return {"ok": False, "error": "Those apps are not in the current scan. Scan again."}
    outcome = closeapps.close(programs, confirm=confirm)
    if outcome["ok"]:
        smartcare.release_closed(scan, running_process_names())
        outcome["categories"] = scan.to_dict()["categories"]
    return outcome


def keep_item(scan: smartcare.SmartScanResult, item_id: str) -> dict[str, Any]:
    """Put one scanned item on the list of things never to clean, and take it out of the results."""
    for category in scan.categories:
        for item in category.items:
            if item.id == item_id and category.keepable:
                outcome = keeplist.add(item.path)
                if outcome["ok"]:
                    for other in scan.categories:
                        other.items = [i for i in other.items if _norm(i.path) != _norm(item.path)]
                        other.size_bytes = sum(i.size_bytes for i in other.items if not i.keep)
                    outcome["path"] = item.path
                return outcome
    return {"ok": False, "error": "That item is not in the current scan. Scan again."}


def clean_selected(
    scan: smartcare.SmartScanResult, item_ids: list[str], confirm: bool = False, dry_run: bool = False,
    progress: Callable[[list[str]], None] | None = None,
) -> dict[str, Any]:
    """Move the chosen items to the Recycle Bin and report what happened to each.

    ``progress`` is called with the IDs dealt with so far.
    """
    started = time.time()
    with recording() as moved_items:
        outcome = _clean_selected(scan, item_ids, confirm, dry_run, progress)
    if outcome.get("moved_items") and not dry_run:
        count = outcome["moved_items"]
        history.record(
            "clean", f"Smart Care: {count} item{'' if count == 1 else 's'}", moved_bytes=outcome["moved_bytes"], moved=moved_items, started=started,
        )
    return outcome


def _clean_selected(
    scan: smartcare.SmartScanResult, item_ids: list[str], confirm: bool, dry_run: bool, progress: Callable[[list[str]], None] | None,
) -> dict[str, Any]:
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
        elif category.id in ("removed_apps", "broken_shortcuts"):
            row.update(_clean_leftover(item.path, running, dry_run) if category.id == "removed_apps" else _clean_shortcut(item, dry_run))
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

    return {
        "ok": True, "dry_run": dry_run, "moved_bytes": sum(row.get("moved_bytes", 0) for row in rows),
        "moved_items": sum(row["status"] == "recycled" for row in rows), "items": rows, "recycle_bin": query_recycle_bin(),
    }
