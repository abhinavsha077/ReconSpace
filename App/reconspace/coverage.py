"""Where Windows apps keep files they can rebuild. Data only: nothing here changes the PC.

The list is ``data/app-caches.json``, adapted from Kudu (MIT, see ``data/KUDU-LICENSE.txt``).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import Any

Root = tuple[str, ...]


@dataclass(frozen=True)
class AppRule:
    """The folders of one app. ``process`` is the program that must be closed before cleaning."""

    name: str
    roots: tuple[Root, ...]
    process: str = ""
    min_age_days: float = 0.0


@lru_cache(maxsize=None)
def load(name: str) -> dict[str, Any]:
    return json.loads(files("reconspace").joinpath("data", name).read_text(encoding="utf-8"))


def _root(path: str) -> Root:
    return tuple(path.split("/"))


def app_rules(category: str) -> tuple[AppRule, ...]:
    return tuple(
        AppRule(row["name"], tuple(map(_root, row["paths"])), row.get("process", ""), row.get("min_age_days", 0))
        for row in load("app-caches.json")["apps"] if row["category"] == category
    )


def log_folders() -> tuple[Root, ...]:
    return tuple(map(_root, load("app-caches.json")["log_folders"]))


# "Default" is the first profile; guests and extra people get their own folder.
_PROFILES = ("Default", "Profile *", "Guest Profile")


@lru_cache(maxsize=None)
def chromium_profiles() -> tuple[AppRule, ...]:
    """Every profile folder of every Chromium browser. Holds sign-ins: never clean one as a whole."""
    rules = []
    for row in load("app-caches.json")["browsers"]["chromium"]:
        bases = [_root(row["base"])]
        if row.get("flat"):  # Opera keeps one profile in the base folder itself; newer versions add "Default"
            roots = [base + tail for base in bases for tail in ((), ("Default",))]
        else:
            roots = [(*base, profile) for base in bases for profile in _PROFILES]
        rules.append(AppRule(row["name"], tuple(roots), row["process"]))
    return tuple(rules)


@lru_cache(maxsize=None)
def browser_cache_rules() -> tuple[AppRule, ...]:
    data = load("app-caches.json")["browsers"]
    rules = []
    for row, profiles in zip(data["chromium"], chromium_profiles()):
        homes = list(profiles.roots)
        shared = [_root(row["base"])]
        if row.get("cache_base"):
            local = _root(row["cache_base"])
            homes += [local, (*local, "Default")]
            shared.append(local)
        roots = [(*home, *_root(cache)) for home in homes for cache in data["profile_caches"]]
        roots += [(*base, cache) for base in shared for cache in data["shared_caches"]]
        rules.append(AppRule(row["name"], tuple(roots), row["process"]))
    for row in data["firefox"]:
        rules.append(AppRule(row["name"], ((*_root(row["base"]), "*", "cache2"),), row["process"]))
    return tuple(rules)


@lru_cache(maxsize=None)
def program_names() -> dict[str, str]:
    """Readable names for programs, such as "Microsoft Edge" for msedge.exe."""
    data = load("app-caches.json")
    names = {"ms-teams.exe": "Microsoft Teams", "photoshop.exe": "Adobe Photoshop"}
    for row in (*data["browsers"]["chromium"], *data["browsers"]["firefox"], *data["apps"]):
        if row.get("process"):
            names.setdefault(row["process"], row["name"])
    return names


def program_name(process: str) -> str:
    process = process.lower()
    return program_names().get(process) or process.removesuffix(".exe").capitalize()
