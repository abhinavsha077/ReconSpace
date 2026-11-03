from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path
from typing import Any

from .base import ActionPlanItem, ActionResult, ActionStatus, ActionType
from ..runner import is_system_protected_path, safe_recycle_path


def is_office_file_cache_protected(path: str) -> bool:
    """Check if path is part of Office Document Cache (OfficeFileCache).

    CRITICAL SAFETY GUARD:
    OfficeFileCache stores un-synced edits for OneDrive and SharePoint.
    Deleting it causes document sync corruption and permanent data loss.
    """
    if not path or not isinstance(path, str):
        return False
    norm = os.path.normcase(os.path.normpath(path))
    return "officefilecache" in norm


def get_safe_disk_cleanup_targets() -> list[dict[str, Any]]:
    """Enumerate safe system cache and log targets."""
    sys_root = os.environ.get("SystemRoot", "C:\\Windows")
    user_prof = os.environ.get("USERPROFILE", "")
    local_app_data = os.environ.get("LOCALAPPDATA", "")

    targets = []

    # 1. Delivery Optimization Logs
    do_logs = os.path.join(sys_root, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization", "Logs")
    targets.append({
        "id": "CLEANUP-DELIVERY-OPTIMIZATION",
        "title": "Clean Delivery Optimization Network Logs",
        "path": do_logs,
        "description": "Logs from Windows Update peer-to-peer delivery optimization.",
    })

    # 2. Local Crash Dumps
    if local_app_data:
        crash_dumps = os.path.join(local_app_data, "CrashDumps")
        targets.append({
            "id": "CLEANUP-CRASH-DUMPS",
            "title": "Clean User Application Crash Dumps",
            "path": crash_dumps,
            "description": "User mode application dump files (*.dmp) left after crashes.",
        })

    # 3. Windows CBS and DISM temporary logs
    cbs_logs = os.path.join(sys_root, "Logs", "CBS")
    targets.append({
        "id": "CLEANUP-CBS-LOGS",
        "title": "Clean Component-Based Servicing Logs",
        "path": cbs_logs,
        "description": "Historical Windows Update and servicing log files.",
    })

    return targets


def execute_dism_cleanup(item: ActionPlanItem, dry_run: bool = False) -> ActionResult:
    """Execute DISM component store cleanup to purge superseded Windows update versions."""
    if dry_run:
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.SUCCESS,
            target="Dism.exe /Online /Cleanup-Image /StartComponentCleanup",
            message="Dry run: DISM component store cleanup would be executed.",
            timestamp=time.time(),
        )

    if os.name != "nt":
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.SUCCESS,
            target="Dism.exe",
            message="Simulated DISM cleanup on non-Windows",
            timestamp=time.time(),
        )

    sys_root = os.environ.get("SystemRoot", "C:\\Windows")
    dism_exe = os.path.join(sys_root, "System32", "Dism.exe")

    try:
        res = subprocess.run(
            [dism_exe, "/Online", "/Cleanup-Image", "/StartComponentCleanup"],
            capture_output=True,
            text=True,
            timeout=1800,  # 30 minute timeout guard
        )
        if res.returncode == 0:
            return ActionResult(
                item_id=item.id,
                status=ActionStatus.SUCCESS,
                target="Dism.exe",
                message="DISM component store cleanup completed successfully.",
                timestamp=time.time(),
            )
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.FAILED,
            target="Dism.exe",
            message=f"DISM returned code {res.returncode}: {res.stderr.strip() or res.stdout.strip()}",
            timestamp=time.time(),
        )
    except subprocess.TimeoutExpired:
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.FAILED,
            target="Dism.exe",
            message="DISM component cleanup exceeded timeout (30 min) and was halted.",
            timestamp=time.time(),
        )
    except Exception as exc:
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.FAILED,
            target="Dism.exe",
            message=f"Failed to invoke DISM: {exc}",
            timestamp=time.time(),
        )


def execute_cache_cleanup(item: ActionPlanItem, dry_run: bool = False) -> ActionResult:
    """Safely clean an approved cache target using safe_recycle_path."""
    target_path = item.target

    # Safety Gate 1: Office File Cache Protection
    if is_office_file_cache_protected(target_path):
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.REJECTED_SAFETY_POLICY,
            target=target_path,
            message="Target is part of OfficeFileCache and is strictly protected against deletion.",
            timestamp=time.time(),
        )

    # Safety Gate 2: System directory protection
    if is_system_protected_path(target_path):
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.REJECTED_SAFETY_POLICY,
            target=target_path,
            message="Target path matches Windows system protection invariants.",
            timestamp=time.time(),
        )

    if not os.path.exists(target_path):
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.SKIPPED_ALREADY_CONFIGURED,
            target=target_path,
            message="Target path does not exist on disk.",
            timestamp=time.time(),
        )

    if dry_run:
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.SUCCESS,
            target=target_path,
            message="Dry run: target cache files would be safely moved to Windows Recycle Bin.",
            timestamp=time.time(),
        )

    success, msg = safe_recycle_path(target_path)
    if success:
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.SUCCESS,
            target=target_path,
            message=msg,
            timestamp=time.time(),
        )
    return ActionResult(
        item_id=item.id,
        status=ActionStatus.FAILED,
        target=target_path,
        message=f"Cleanup failed: {msg}",
        timestamp=time.time(),
    )


class DiskCleanupEngine:
    @staticmethod
    def generate_plan() -> list[ActionPlanItem]:
        items: list[ActionPlanItem] = []

        # 1. DISM Component Store Cleanup
        items.append(ActionPlanItem(
            id="CLEANUP-DISM-COMPONENTSTORE",
            action_type=ActionType.DISM_CLEANUP,
            category="disk_cleanup",
            title="Clean Superseded Windows Updates (DISM Component Store)",
            description="Removes superseded update packages and recovers multiple gigabytes of disk space safely.",
            target="Dism.exe /Online /Cleanup-Image /StartComponentCleanup",
            desired_state={"action": "StartComponentCleanup"},
            estimated_benefit="Recovers 1-5 GB of disk space from superseded OS update components.",
            requires_elevation=True,
        ))

        # 2. System and user caches
        targets = get_safe_disk_cleanup_targets()
        for t in targets:
            items.append(ActionPlanItem(
                id=t["id"],
                action_type=ActionType.RECYCLE_PATH,
                category="disk_cleanup",
                title=t["title"],
                description=t["description"],
                target=t["path"],
                desired_state={"action": "safe_recycle"},
                estimated_benefit="Recovers disk space from old diagnostics and logs.",
                requires_elevation=True,
            ))

        # 3. Browser shader and code caches (strictly preserving logins and history)
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            chrome_shader = os.path.join(local_app, "Google", "Chrome", "User Data", "Default", "GPUCache")
            items.append(ActionPlanItem(
                id="CLEANUP-BROWSER-SHADER-CACHES",
                action_type=ActionType.RECYCLE_PATH,
                category="disk_cleanup",
                title="Clean Browser GPU & Shader Caches",
                description="Removes compiled WebGL and GPU shader caches while strictly preserving cookies and history.",
                target=chrome_shader,
                desired_state={"action": "safe_recycle"},
                estimated_benefit="Frees stale GPU shader cache entries without losing browser session data.",
                requires_elevation=False,
            ))

        return items
