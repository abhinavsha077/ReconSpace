"""Quick Clean: measure and clear known disposable folders without a full audit.

The browser only ever sends item IDs. Paths always come from this module's own list, so a
request cannot name an arbitrary folder.
"""

from __future__ import annotations

import os
import shutil
import string
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, wait
from typing import Any, Callable

from . import history, keeplist
from .actions.safety import is_user_admin
from .runner import (
    check_active_process_locks,
    execute_action_pipeline,
    is_contents_only_dir,
    is_managed_cleanup_dir,
    managed_cleanup_dirs,
    measure_path,
    query_recycle_bin,
    recording,
    recycle_folder_contents,
    running_process_names,
)
from .windows_collectors import application_cache_targets

IS_WINDOWS = os.name == "nt"

_GROUPS = {"browser": "Browsers", "electron": "Apps", "media": "Apps", "shader": "Graphics", "developer": "Developer tools"}


def _fixed_targets() -> list[dict[str, Any]]:
    local = os.environ.get("LOCALAPPDATA", "")
    targets = [{
        "id": "temp", "title": "Temporary files", "group": "System", "paths": [os.environ.get("TEMP") or os.path.join(local, "Temp")],
        "description": "Leftovers from installers and apps. Anything used in the last 24 hours is kept.", "recommended": True,
    }]
    if local:
        targets += [
            {
                "id": "crash-dumps", "title": "App crash dumps", "group": "System", "paths": [os.path.join(local, "CrashDumps")],
                "description": "Memory snapshots saved when apps crash. Only useful for debugging.", "recommended": True,
            },
            {
                "id": "error-reports", "title": "Your error reports", "group": "System",
                "paths": [os.path.join(local, "Microsoft", "Windows", "WER", "ReportArchive")],
                "description": "Crash reports Windows has already handled.", "recommended": True,
            },
        ]
    for path, label in managed_cleanup_dirs().items():
        # Crash evidence is worth keeping until someone has looked at the crash.
        diagnostic = path.endswith(("minidump", "livekernelreports"))
        targets.append({
            "id": "win-" + label.lower().replace(" ", "-"), "title": label, "group": "Windows", "paths": [path],
            "description": "Keep these if you are investigating blue screens." if diagnostic else "Managed by Windows and recreated when needed.",
            "recommended": not diagnostic,
        })
    return targets


def _cache_targets() -> list[dict[str, Any]]:
    """One row per app, covering every browser profile."""
    rows: dict[str, dict[str, Any]] = {}
    for cache in application_cache_targets():
        app, kind = cache["app"], cache["category"]
        developer = kind == "developer" and app != "Visual Studio Code"  # VS Code rebuilds its own, like a browser
        row = rows.setdefault(app, {
            "id": "cache-" + app.lower().replace(" ", "-"), "title": f"{app} cache", "group": _GROUPS.get(kind, "Apps"), "paths": [],
            "description": (
                "Packages download again when a project next needs them." if developer
                else f"{app} rebuilds this by itself. Sign-ins and settings stay."
            ),
            "recommended": not developer and kind != "media",
        })
        row["paths"].append(cache["path"])
    return list(rows.values())


def _targets() -> list[dict[str, Any]]:
    targets, kept = _fixed_targets() + _cache_targets(), keeplist.forms()
    for target in targets:
        target["paths"] = [p for p in target["paths"] if p and os.path.isdir(p) and (is_contents_only_dir(p) or not keeplist.touches(p, kept))]
    return [target for target in targets if target["paths"]]


class Measurement:
    """Sizes of every disposable folder, gathered in the background. Reads only.

    One developer cache can hold 100,000 files, so results are usable before the last one is in.
    """

    def __init__(self) -> None:
        self.id = uuid.uuid4().hex
        self.running, self.admin = running_process_names(), is_user_admin()
        self.targets = _targets()
        pool = ThreadPoolExecutor(8, thread_name_prefix="reconspace-measure")
        self.jobs = [[pool.submit(self._measure, path) for path in target["paths"]] for target in self.targets]
        pool.shutdown(wait=False)

    @staticmethod
    def _measure(path: str) -> tuple[int, int]:
        if is_contents_only_dir(path):
            found = recycle_folder_contents(path, dry_run=True)
            return found["bytes"], found["moved"]
        return measure_path(path)[:2]

    def result(self, timeout: float | None = None) -> dict[str, Any]:
        """What is known after waiting up to ``timeout`` seconds; None waits for everything."""
        wait([job for jobs in self.jobs for job in jobs], timeout=timeout)
        items = []
        for target, jobs in zip(self.targets, self.jobs):
            item = dict(target, measuring=not all(job.done() for job in jobs))
            sizes = [job.result() for job in jobs if job.done()]
            item["size_bytes"], item["items"] = sum(size for size, _ in sizes), sum(files for _, files in sizes)
            item["needs_admin"] = is_managed_cleanup_dir(item["paths"][0])
            # Windows hides some of its folders from standard users, so "0 bytes" there means unknown.
            if not item["size_bytes"] and not item["measuring"] and not (item["needs_admin"] and not self.admin):
                continue
            item["close_first"] = sorted({name for path in item["paths"] for name in check_active_process_locks(path, self.running)})
            item["available"] = not item["close_first"] and (self.admin or not item["needs_admin"])
            items.append(item)
        items.sort(key=lambda item: (not item["available"], item["measuring"], -item["size_bytes"]))
        return {
            "ok": True, "job": self.id, "measuring": any(item["measuring"] for item in items),
            "is_admin": self.admin, "items": items, "recycle_bin": query_recycle_bin(), "drives": drive_space(),
            "recommended_bytes": sum(i["size_bytes"] for i in items if i["available"] and i["recommended"]),
        }


_current: Measurement | None = None


def scan() -> dict[str, Any]:
    """Measure everything and wait for it."""
    return Measurement().result()


def scan_progress(job: str = "") -> dict[str, Any]:
    """For the page: start measuring, or with the job ID of an earlier answer, continue it."""
    global _current
    current = _current
    if current is None or current.id != job:
        current = _current = Measurement()
        return current.result(timeout=0.8)
    return current.result(timeout=2)


def drive_space() -> list[dict[str, Any]]:
    """Total and free space for local fixed drives."""
    if not IS_WINDOWS:
        return []
    import ctypes

    drives = []
    for letter in string.ascii_uppercase:
        root = f"{letter}:\\"
        if ctypes.windll.kernel32.GetDriveTypeW(root) != 3:  # DRIVE_FIXED
            continue
        try:
            usage = shutil.disk_usage(root)
        except OSError:
            continue
        drives.append({"drive": f"{letter}:", "total_bytes": usage.total, "free_bytes": usage.free})
    return drives


def clean(ids: list[str], confirm: bool = False, progress: Callable[[dict[str, Any]], None] | None = None) -> dict[str, Any]:
    """Move the chosen items to the Recycle Bin."""
    if confirm is not True:
        return {"ok": False, "error": "Cleaning needs explicit confirmation."}
    wanted = set(ids)
    owners = {os.path.normcase(os.path.abspath(path)): target["title"] for target in _targets() if target["id"] in wanted for path in target["paths"]}
    if not owners:
        return {"ok": False, "error": "Nothing to clean was selected."}
    started = time.time()
    with recording() as moved:
        result = execute_action_pipeline(list(owners), dry_run=False, confirm=True, progress_callback=progress)
    for action in result["actions"]:
        action["title"] = owners.get(os.path.normcase(action["path"]), action["path"])
    done = list(dict.fromkeys(a["title"] for a in result["actions"] if a["status"] == "SUCCESS_RECYCLED"))
    if done:
        history.record("clean", "Quick Clean: " + ", ".join(done), moved_bytes=result["total_freed_bytes"], moved=moved, started=started)
    return {
        "ok": True, "moved_bytes": result["total_freed_bytes"], "actions": result["actions"],
        "cleaned": sum(a["status"] == "SUCCESS_RECYCLED" for a in result["actions"]), "recycle_bin": query_recycle_bin(),
    }
