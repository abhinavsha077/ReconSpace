"""Storage findings derived from one filesystem scan.

Each collector used to walk the drive again. They now read a ``StorageIndex`` built from
the scan the audit has already done. Called on their own, they scan ``root`` once.
"""

from __future__ import annotations

import os
import re
from collections import defaultdict
from dataclasses import dataclass
from functools import cached_property
from typing import Any

from .models import ApplicationRecord, CollectorResult, FileRecord
from .runner import measure_path
from .scanner import ScanConfig, ScanInventory, scan_filesystem

MB = 1024 * 1024


@dataclass
class StorageIndex:
    root: str
    directory_sizes: dict[str, int]
    file_counts: dict[str, int]
    files: list[FileRecord]
    project_markers: dict[str, list[str]]

    @classmethod
    def from_inventory(cls, inventory: ScanInventory) -> "StorageIndex":
        return cls(
            inventory.stats.root, inventory.directory_sizes, inventory.directory_file_counts,
            inventory.interesting_files, inventory.project_markers,
        )

    @classmethod
    def scan(cls, root: str) -> "StorageIndex":
        return cls.from_inventory(scan_filesystem(ScanConfig(root=root, top_files=0, top_directories=0, interesting_file_min_bytes=MB)))

    @cached_property
    def children(self) -> dict[str, list[str]]:
        """Folder -> names of its subfolders."""
        output: dict[str, list[str]] = defaultdict(list)
        for path in self.directory_sizes:
            parent, name = os.path.split(path)
            output[parent].append(name)
        return output

    def measure(self, path: str) -> tuple[int, int]:
        """(bytes, files) for a folder: from the scan when covered, otherwise measured now."""
        normalized = os.path.normpath(path)
        if os.path.normcase(normalized).startswith(self.root.rstrip(os.sep) + os.sep):
            # The scan root is lower-cased; everything below it keeps its real spelling.
            normalized = self.root.rstrip(os.sep) + normalized[len(self.root.rstrip(os.sep)):]
        if normalized in self.directory_sizes:
            return self.directory_sizes[normalized], self.file_counts.get(normalized, 0)
        size, files, _ = measure_path(path) if os.path.isdir(path) else (0, 0, "")
        return size, files


def _index(root: str, index: StorageIndex | None) -> StorageIndex | None:
    if index is not None:
        return index
    return StorageIndex.scan(root) if os.path.isdir(root) else None


def collect_wsl_docker_vhdx(root: str = "C:\\", index: StorageIndex | None = None) -> CollectorResult:
    """Enumerate WSL2 and Docker VHDX virtual disk files, reporting dynamic expansion and compaction guidance."""
    candidates: dict[str, str] = {}

    def add(path: str) -> None:
        if os.path.isfile(path):
            candidates.setdefault(os.path.normcase(path), path)

    local = os.environ.get("LOCALAPPDATA", "")
    if local:
        add(os.path.join(local, "Docker", "wsl", "disk", "docker_data.vhdx"))
        add(os.path.join(local, "Docker", "wsl", "data", "ext4.vhdx"))
        try:
            with os.scandir(os.path.join(local, "Packages")) as packages:
                for entry in packages:
                    add(os.path.join(entry.path, "LocalState", "ext4.vhdx"))
        except OSError:
            pass
    index = _index(root, index)
    for record in index.files if index else ():
        if record.extension == ".vhdx":
            add(record.path)

    items: list[dict[str, Any]] = []
    for path in candidates.values():
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        lowered = path.casefold()
        name = os.path.basename(os.path.dirname(os.path.dirname(path)))
        if "docker" in lowered:
            name = "Docker Desktop Data"
        elif "kali" in lowered:
            name = "Kali WSL2 Distro"
        items.append({
            "path": path,
            "name": name,
            "is_docker": "docker" in lowered,
            "file_size_bytes": size,
            "formatted_size": f"{size / (1024**3):.2f} GB" if size >= 1024**3 else f"{size / MB:.1f} MB",
            "compaction_recipe": f"wsl --shutdown; Optimize-VHD -Path '{path}' -Mode Full",
            "relocation_guidance": "If system drive is low on space, export and import to a secondary volume: wsl --export <distro> <path.tar>; wsl --import <distro> <new_dir> <path.tar>",
        })
    return CollectorResult(name="wsl_docker_vhdx", ok=True, data={
        "total_vhdx_count": len(items), "total_vhdx_bytes": sum(x["file_size_bytes"] for x in items), "items": items,
    })


def collect_legacy_package_stores(root: str = "C:\\", index: StorageIndex | None = None) -> CollectorResult:
    """Detect multi-version package manager stores (e.g., .pnpm-store v3, v10 vs active v11)."""
    index = _index(root, index)
    stores: list[dict[str, Any]] = []

    def versions(folder: str, pattern: str) -> list[str]:
        try:
            with os.scandir(folder) as entries:
                names = [e.name for e in entries if e.is_dir(follow_symlinks=False) and re.match(pattern, e.name, re.I)]
        except OSError:
            return []
        return sorted(names, key=lambda name: [int(x) for x in re.findall(r"\d+", name)])

    bases = {os.path.normcase(os.path.abspath(p)): p for p in (os.path.expanduser("~"), root) if p}
    for base in bases.values():
        for manager, folder, pattern in (
            ("pnpm", os.path.join(base, ".pnpm-store"), r"^v\d+$"),
            ("gradle", os.path.join(base, ".gradle", "caches"), r"^\d+\.\d+"),
        ):
            names = versions(folder, pattern)
            for name in names:
                active = name == names[-1]
                if active and manager == "gradle":
                    continue
                path = os.path.join(folder, name)
                size, files = index.measure(path) if index else measure_path(path)[:2]
                superseded = "Obsolete store version" if manager == "pnpm" else f"Superseded Gradle cache (newer {names[-1]} present)"
                stores.append({
                    "manager": manager, "store_path": folder, "version_folder": name, "path": path,
                    "file_count": files, "size_bytes": size, "is_active": active,
                    "status": "Active store" if active else superseded, "safe_to_clean": not active,
                })
    stale = [s for s in stores if s["safe_to_clean"]]
    return CollectorResult(name="legacy_package_stores", ok=True, data={
        "stores": stores,
        "obsolete_bytes_total": sum(s["size_bytes"] for s in stale),
        "obsolete_files_total": sum(s["file_count"] for s in stale),
    })


def collect_cloud_sync_residue(root: str = "C:\\", index: StorageIndex | None = None) -> CollectorResult:
    """Identify abandoned or interrupted cloud sync upload chunks (.tmp.driveupload, .dropbox.cache)."""
    index = _index(root, index)
    items: list[dict[str, Any]] = []
    for path, size in (index.directory_sizes.items() if index else ()):
        name = os.path.basename(path)
        lowered = name.casefold()
        if lowered not in {".tmp.driveupload", ".dropbox.cache", ".onedrive.sync"} and not lowered.endswith(".driveupload"):
            continue
        provider = "Dropbox" if "dropbox" in lowered else "OneDrive" if "onedrive" in lowered else "Google Drive"
        items.append({
            "path": path, "folder_name": name, "provider": provider,
            "size_bytes": size, "file_count": index.file_counts.get(path, 0),
            "why_it_exists": f"Abandoned {provider} upload chunk cache from interrupted file sync",
            "recommendation": f"Safe to purge if {provider} is not actively syncing files",
            "tier": 1,
        })
    return CollectorResult(name="cloud_sync_residue", ok=True, data={
        "items": items, "total_bytes": sum(x["size_bytes"] for x in items), "total_files": sum(x["file_count"] for x in items),
    })


_INSTALLER_NAME = re.compile(r"setup|install|x64|x86|amd64")
# Words too common in product names to identify one.
_GENERIC_APP_WORDS = {
    "preview", "release", "edition", "package", "update", "microsoft", "windows", "desktop", "player", "tools",
    "driver", "drivers", "studio", "client", "server", "runtime", "setup", "installer", "install", "software",
    "manager", "service", "services", "application", "visual", "build", "version", "user", "system", "support",
    "control", "center", "assistant", "launcher", "framework", "library", "redistributable", "additional", "minimum",
    "amd64", "arm64", "host", "core", "shared", "language", "pack", "for", "with", "and", "the", "free", "community",
}


def collect_app_installer_correlations(
    installed_apps: list[ApplicationRecord] | None = None, root: str = "C:\\", index: StorageIndex | None = None,
) -> CollectorResult:
    """Cross-reference standalone .exe/.msi installers with already installed applications."""
    matches: list[dict[str, Any]] = []
    index = _index(root, index) if installed_apps else None
    tokens: dict[str, str] = {}
    for app in installed_apps or ():
        for word in re.split(r"[\s\-_()]+", str(app.name or "").casefold()):
            if len(word) >= 4 and not word[0].isdigit() and word not in _GENERIC_APP_WORDS:
                tokens.setdefault(word, app.name)
    for record in index.files if index else ():
        name = os.path.basename(record.path)
        stem = os.path.splitext(name)[0].casefold()
        if record.extension not in {".exe", ".msi"} or record.size_bytes < 10 * MB or not _INSTALLER_NAME.search(stem):
            continue
        app = next((tokens[word] for word in tokens if word in stem), None)
        if app:
            matches.append({
                "installer_path": record.path, "file_name": name, "size_bytes": record.size_bytes, "matched_app": app,
                "rationale": f"Software '{app}' is already installed; standalone installer kit is likely redundant.",
                "tier": 1,
            })
    return CollectorResult(name="app_installer_correlations", ok=True, data={
        "matches": matches[:30], "reclaimable_bytes": sum(m["size_bytes"] for m in matches),
    })


_ARCHIVE_EXTENSIONS = (".tar.gz", ".zip", ".7z", ".rar", ".tgz")


def _same_name(archive: str, folder: str) -> bool:
    if archive == folder:
        return True
    short, long = sorted((archive, folder), key=len)
    # "tool" beside "tool-1.2" is a match; "in" beside "main" is not.
    return len(short) >= 5 and long.startswith(short) and not long[len(short)].isalnum()


def collect_archive_directory_correlations(root: str = "C:\\", index: StorageIndex | None = None) -> CollectorResult:
    """Identify compressed archives (.zip, .7z) sitting alongside already-unpacked folders."""
    index = _index(root, index)
    found: list[dict[str, Any]] = []
    for record in index.files if index else ():
        name = os.path.basename(record.path)
        extension = next((ext for ext in _ARCHIVE_EXTENSIONS if name.casefold().endswith(ext)), "")
        if not extension or record.size_bytes < 5 * MB:
            continue
        stem = re.sub(r"[\-_](installer|build|setup|master|main|v?\d+(\.\d+)*)$", "", name.casefold()[:-len(extension)].strip()).strip()
        parent = os.path.dirname(record.path)
        folder = next((d for d in index.children.get(parent, ()) if stem and _same_name(stem, d.casefold())), None)
        if folder:
            found.append({
                "archive_path": record.path, "archive_file": name, "archive_size_bytes": record.size_bytes,
                "extracted_folder_path": os.path.join(parent, folder), "matched_folder": folder,
                "rationale": f"Archive '{name}' exists alongside unpacked directory '{folder}'. If unpacked files are verified, source archive may be redundant.",
                "tier": 2,
            })
    return CollectorResult(name="archive_directory_correlations", ok=True, data={
        "correlations": found[:25], "total_bytes": sum(c["archive_size_bytes"] for c in found),
    })


def collect_ephemeral_dev_builds(root: str = "C:\\", index: StorageIndex | None = None) -> CollectorResult:
    """Identify project build output trees (Flutter build/, Rust target/)."""
    index = _index(root, index)
    builds: list[dict[str, Any]] = []
    for project, markers in (index.project_markers.items() if index else ()):
        if re.search(r"[\\/](pub[\\/]cache|\.pub-cache|node_modules|\.cargo[\\/]registry)[\\/]", project, re.I):
            continue  # a downloaded package, not a project of yours
        names = {m.casefold() for m in markers}
        for marker, folder, framework, minimum, command, tier in (
            ("pubspec.yaml", "build", "Flutter", 10 * MB, "flutter clean", 1),
            ("cargo.toml", "target", "Rust / Cargo", 50 * MB, "cargo clean", 2),
        ):
            path = os.path.join(project, folder)
            size = index.directory_sizes.get(path, 0)
            if marker in names and size >= minimum:
                builds.append({
                    "project_path": project, "project_name": os.path.basename(project), "framework": framework,
                    "build_path": path, "size_bytes": size, "file_count": index.file_counts.get(path, 0),
                    "clean_command": command, "tier": tier,
                })
    builds.sort(key=lambda b: b["size_bytes"], reverse=True)
    return CollectorResult(name="ephemeral_dev_builds", ok=True, data={
        "builds": builds, "total_bytes": sum(b["size_bytes"] for b in builds),
    })
