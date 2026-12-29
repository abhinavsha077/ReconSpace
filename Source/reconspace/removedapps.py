"""Folders left behind by apps that were removed outside ReconSpace, for example in Windows Settings.

A folder with no matching app is not proof of a leftover: portable apps, games and shared runtimes look
the same. So ReconSpace remembers the apps it has seen installed, and only looks for a folder named
exactly after one of them once it is gone. This is Kudu's ownership rule; see ``data/KUDU-LICENSE.txt``.
"""

from __future__ import annotations

import ntpath
import os
import re
from typing import Any, Callable

from . import coverage, localstore
from .apps import _data_folders, _plain, desktop_apps

_NAME = "known-apps.json"
_KEEP = 3000
_SAVED = ("name", "publisher", "location")
# What games call their saved progress. Shown as a warning: these folders stay unless you pick them.
_SAVES = re.compile(r"(?i)\.(?:sav|save|sl2|lsv|lsf|profile)$|^save[sd]?(?: ?games?)?$")


def _known() -> list[dict[str, str]]:
    return [
        {key: str(app.get(key) or "") for key in _SAVED}
        for app in localstore.read(_NAME, []) if isinstance(app, dict) and app.get("name")
    ]


def _key(app: dict[str, str]) -> tuple[str, ...]:
    return _plain(app["name"]), app["publisher"].lower(), app["location"].rstrip("\\/").lower()


def remember(installed: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Add the apps installed now to the list and return everything seen before."""
    before = _known()
    now = [{"name": app["name"], "publisher": app["publisher"], "location": app["_location"]} for app in installed]
    merged = {_key(app): app for app in (*before, *now)}
    if len(merged) > len(before):
        try:
            localstore.write(_NAME, list(merged.values())[-_KEEP:])
        except OSError:
            pass  # a full disk must not stop a scan
    return before


def _shared(name: str) -> bool:
    """Names several apps, Windows or game saves use."""
    data = coverage.load("shared-folders.json")
    name = name.lower()
    return name in data["names"] or name.startswith(tuple(data["prefixes"]))


def gone(installed: list[dict[str, Any]], before: list[dict[str, str]]) -> list[dict[str, str]]:
    """Apps seen earlier that are no longer installed and have no program left in their folder."""
    if not installed:
        return []  # Windows always lists something, so an empty list means it could not be read
    names = {_plain(app["name"]) for app in installed}
    return [
        app for app in before
        if _plain(app["name"]) not in names and not _shared(_plain(app["name"]))
        and not (app["location"] and _any_file(app["location"], lambda name: name.lower().endswith(".exe"), unsure=True))
    ]


def _any_file(folder: str, wanted: Callable[[str], bool], unsure: bool, limit: int = 5000) -> bool:
    """True when a file or folder name inside matches. ``unsure`` is the answer for a folder too large to check."""
    seen = 0
    for _, inner, files in os.walk(folder):
        for name in (*inner, *files):
            seen += 1
            if wanted(name):
                return True
            if seen > limit:
                return unsure
    return False


def folders(running: set[str] | None = None) -> list[dict[str, Any]]:
    """Leftover folders of removed apps. Reads only, apart from the list of apps seen."""
    installed = desktop_apps()
    before = remember(installed)
    found: dict[str, dict[str, Any]] = {}
    for app in gone(installed, before):
        others = [{"name": other["name"]} for other in installed]
        for path in _data_folders({"name": app["name"], "publisher": app["publisher"], "_location": app["location"]}, others):
            # A program inside that is running now means something still uses the folder.
            if _shared(ntpath.basename(path)) or _any_file(path, lambda name: name.lower() in (running or ()), unsure=False):
                continue
            saves = _any_file(path, lambda name: bool(_SAVES.search(name)), unsure=True)
            found.setdefault(os.path.normcase(path), {"path": path, "app": app["name"], "saves": saves})
    # A publisher folder and the app folder inside it are one leftover.
    return [item for key, item in found.items() if not any(key != other and key.startswith(other + os.sep) for other in found)]
