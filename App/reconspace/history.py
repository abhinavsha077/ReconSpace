"""A plain record of what ReconSpace changed on this PC, newest entries last on disk.

Cleanups also keep a receipt: the original places of what went to the Recycle Bin, so ``restore``
can put it back. Receipts are deleted when the Recycle Bin is emptied.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from typing import Any, Iterable

_LOCK = threading.Lock()
_KEEP = 500
_KEEP_RECEIPTS = 60
_RECEIPT_ID = re.compile(r"[0-9a-f]{12}")


def _path() -> str:
    # The override keeps test runs out of the user's own history.
    return os.environ.get("RECONSPACE_HISTORY") or os.path.join(
        os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "ReconSpace", "history.jsonl",
    )


def _receipts() -> str:
    return os.path.join(os.path.dirname(_path()), "receipts")


def _receipt_path(entry_id: str) -> str:
    if not _RECEIPT_ID.fullmatch(entry_id):
        raise ValueError("unknown history entry")
    return os.path.join(_receipts(), entry_id + ".json")


def _receipt_names() -> list[str]:
    """Oldest first."""
    try:
        with os.scandir(_receipts()) as found:
            return [e.name for e in sorted(found, key=lambda e: e.stat().st_mtime) if e.name.endswith(".json")]
    except OSError:
        return []


def _forget(names: Iterable[str]) -> None:
    for name in names:
        try:
            os.remove(os.path.join(_receipts(), name))
        except OSError:
            pass


def save_receipt(entry_id: str, receipt: dict[str, Any]) -> None:
    path = _receipt_path(entry_id)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w", encoding="utf-8") as handle:
        json.dump(receipt, handle, ensure_ascii=False)
    os.replace(path + ".tmp", path)


def receipt(entry_id: str) -> dict[str, Any] | None:
    try:
        with open(_receipt_path(entry_id), encoding="utf-8") as handle:
            found = json.load(handle)
    except (OSError, ValueError):
        return None
    return found if isinstance(found, dict) and isinstance(found.get("items"), list) else None


def drop_all_receipts() -> None:
    """The Recycle Bin is empty, so nothing can come back and the list of moved files has no use."""
    with _LOCK:
        _forget(_receipt_names())


def drop_receipt(entry_id: str) -> None:
    _forget([os.path.basename(_receipt_path(entry_id))])


def record(action: str, title: str, freed_bytes: int = 0, moved_bytes: int = 0, moved: list[tuple[str, int]] | None = None, started: float | None = None) -> None:
    """Add one entry. ``moved_bytes`` sit in the Recycle Bin; ``freed_bytes`` are really gone.

    ``moved`` lists what went to the Recycle Bin, and ``started`` when that began, so it can be put back.
    A full disk is a normal reason to run ReconSpace, so failing to write this never fails the change.
    """
    now = time.time()
    entry: dict[str, Any] = {"time": now, "action": action, "title": title, "freed_bytes": freed_bytes, "moved_bytes": moved_bytes}
    try:
        with _LOCK:
            os.makedirs(os.path.dirname(_path()), exist_ok=True)
            if action == "empty":
                _forget(_receipt_names())
            if moved:
                entry["id"] = uuid.uuid4().hex[:12]
                entry["items"] = len(moved)
                save_receipt(entry["id"], {"started": now if started is None else started, "finished": now, "items": [[path, size] for path, size in moved]})
                _forget(_receipt_names()[:-_KEEP_RECEIPTS])
            with open(_path(), "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def entries(limit: int = _KEEP) -> list[dict[str, Any]]:
    """Newest first. A line cut short by a crash is skipped."""
    try:
        with open(_path(), encoding="utf-8") as handle:
            lines = handle.readlines()[-limit:]
    except (OSError, UnicodeDecodeError):
        return []
    found = []
    for line in reversed(lines):
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and isinstance(entry.get("time"), (int, float)):
            found.append(entry)
    return found


def summary() -> dict[str, Any]:
    found = entries()
    saved = {name.removesuffix(".json") for name in _receipt_names()}
    for entry in found:
        entry["can_restore"] = entry.get("id") in saved
    return {"ok": True, "entries": found, "freed_bytes": sum(int(e.get("freed_bytes") or 0) for e in found)}
