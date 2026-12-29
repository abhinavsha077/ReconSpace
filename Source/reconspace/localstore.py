"""ReconSpace's own small files in %LOCALAPPDATA%\\ReconSpace. Nothing here leaves the PC."""

from __future__ import annotations

import json
import os
from typing import Any


def folder(*parts: str) -> str:
    # The override keeps test runs out of the user's own files.
    base = os.environ.get("RECONSPACE_DATA") or os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "ReconSpace")
    return os.path.join(base, *parts)


def read(name: str, default: Any) -> Any:
    """The saved value, or ``default`` when there is none or it cannot be read."""
    try:
        with open(folder(name), encoding="utf-8") as handle:
            value = json.load(handle)
    except (OSError, ValueError):
        return default
    return value if isinstance(value, type(default)) else default


def write(name: str, value: Any) -> None:
    """Save in one step, so a crash or a full disk leaves the previous version. Raises OSError."""
    path = folder(name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temporary = f"{path}.{os.getpid()}.tmp"
    try:
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.remove(temporary)
