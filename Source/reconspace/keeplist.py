"""Files and folders the user told ReconSpace never to suggest or clean.

The cleaner itself checks this list (``runner``), so it holds on every page and in the command line.
"""

from __future__ import annotations

import hashlib
import os
import threading
from typing import Any

from . import localstore

_NAME = "keep.json"
_LOCK = threading.Lock()
_MAX = 500


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def paths() -> list[str]:
    return [path for path in localstore.read(_NAME, []) if isinstance(path, str) and path]


def forms() -> frozenset[str]:
    """Every listed path, as written and with links in it resolved."""
    return frozenset(form for path in paths() for form in (_norm(path), _norm(os.path.realpath(path))))


def touches(path: str, kept: frozenset[str] | None = None) -> bool:
    """True when cleaning ``path`` would move something on the list: the item, a folder it is in, or something inside it.

    Pass ``forms()`` as ``kept`` when checking many paths.
    """
    kept = forms() if kept is None else kept
    if not kept or not path:
        return False
    for own in {_norm(path), _norm(os.path.realpath(path))}:
        for entry in kept:
            if own == entry or own.startswith(entry.rstrip(os.sep) + os.sep) or entry.startswith(own.rstrip(os.sep) + os.sep):
                return True
    return False


def covers(path: str, kept: frozenset[str]) -> bool:
    """True when the item itself, or a folder it is in, is listed. For walking through folders."""
    own = _norm(path)
    return any(own == entry or own.startswith(entry.rstrip(os.sep) + os.sep) for entry in kept)


def _id(path: str) -> str:
    return hashlib.sha256(_norm(path).encode("utf-8", "surrogatepass")).hexdigest()[:16]


def public() -> list[dict[str, Any]]:
    return [{"id": _id(path), "path": path} for path in paths()]


def add(path: str) -> dict[str, Any]:
    with _LOCK:
        kept = paths()
        if _norm(path) not in map(_norm, kept):
            if len(kept) >= _MAX:
                return {"ok": False, "error": f"The list is full ({_MAX} items). Remove one first."}
            try:
                localstore.write(_NAME, [*kept, os.path.abspath(path)])
            except OSError as exc:
                return {"ok": False, "error": f"The list could not be saved: {exc.strerror or exc}"}
    return {"ok": True, "items": public()}


def release(item_id: str) -> dict[str, Any]:
    with _LOCK:
        kept = paths()
        left = [path for path in kept if _id(path) != item_id]
        if len(left) == len(kept):
            return {"ok": False, "error": "That item is no longer on the list."}
        try:
            localstore.write(_NAME, left)
        except OSError as exc:
            return {"ok": False, "error": f"The list could not be saved: {exc.strerror or exc}"}
    return {"ok": True, "items": public()}
