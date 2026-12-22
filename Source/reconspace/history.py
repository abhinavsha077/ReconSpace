"""A plain record of what ReconSpace changed on this PC, newest entries last on disk."""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Any

_LOCK = threading.Lock()
_KEEP = 500


def _path() -> str:
    # The override keeps test runs out of the user's own history.
    return os.environ.get("RECONSPACE_HISTORY") or os.path.join(
        os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "ReconSpace", "history.jsonl",
    )


def record(action: str, title: str, freed_bytes: int = 0, moved_bytes: int = 0) -> None:
    """Add one entry. ``moved_bytes`` sit in the Recycle Bin; ``freed_bytes`` are really gone.

    A full disk is a normal reason to run ReconSpace, so failing to write this never fails the change.
    """
    entry = {"time": time.time(), "action": action, "title": title, "freed_bytes": freed_bytes, "moved_bytes": moved_bytes}
    try:
        with _LOCK:
            os.makedirs(os.path.dirname(_path()), exist_ok=True)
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
    return {"ok": True, "entries": found, "freed_bytes": sum(int(e.get("freed_bytes") or 0) for e in found)}
