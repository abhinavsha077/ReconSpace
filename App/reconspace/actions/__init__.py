from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from .. import __version__ as PLAN_VERSION
from .base import ActionPlanItem, ActionResult, ActionStatus, ActionType
from .debloat_registry import DebloatRegistryEngine
from .disk_cleanup import DiskCleanupEngine, execute_cache_cleanup, execute_dism_cleanup
from .intune_exporter import export_intune_package
from .ledger import ReversibleLedger, compute_ledger_hash, create_ledger, list_ledgers, load_ledger
from .safety import check_preflight_safety, is_user_admin
from .service_manager import (
    STARTUP_RANK,
    ServiceManagerEngine,
    configure_service_startup,
    get_service_startup,
    rollback_service_action,
)
from .system_tuning import (
    HardwareProfile,
    SystemTuningEngine,
    detect_hardware_profile,
    execute_registry_action,
    hibernation_enabled,
    read_registry_state,
    rollback_registry_action,
)

# Preselected in the UI: useful on any PC, quick, and easy to undo. Everything else is opt-in.
RECOMMENDED_IDS = {
    "DEBLOAT-BING-SEARCH", "DEBLOAT-SEARCH-SUGGESTIONS", "DEBLOAT-RECALL", "DEBLOAT-ADS", "DEBLOAT-ADVERTISING-ID",
    "DEBLOAT-MENU-DELAY", "DEBLOAT-TASKBAR-ENDTASK", "TUNE-LONG-PATHS",
    "SVC-DIS-RETAILDEMO", "SVC-DEM-FAX", "SVC-DEM-MAPSBROKER",
    "CLEANUP-CRASH-DUMPS", "CLEANUP-DELIVERY-OPTIMIZATION", "CLEANUP-CBS-LOGS",
}


def compute_manifest_sha256(items: list[dict[str, Any]]) -> str:
    """Hash what each item would do, so an edited value is caught as well as an edited target."""
    tokens = [
        json.dumps([item.get("id"), item.get("action_type"), item.get("target"), item.get("desired_state")], sort_keys=True)
        for item in sorted(items, key=lambda x: str(x.get("id", "")))
    ]
    return hashlib.sha256("|".join(tokens).encode("utf-8")).hexdigest()


def _catalog(
    profile: HardwareProfile, tuning: bool = True, services: bool = True, debloat: bool = True, cleanup: bool = True,
) -> list[ActionPlanItem]:
    items: list[ActionPlanItem] = []
    if tuning:
        items.extend(SystemTuningEngine.generate_plan(profile))
    if services:
        items.extend(ServiceManagerEngine.generate_plan())
    if debloat:
        items.extend(DebloatRegistryEngine.generate_plan())
    if cleanup:
        items.extend(DiskCleanupEngine.generate_plan())
    return items


def _current_state(item: ActionPlanItem) -> tuple[str, bool]:
    """Return (what the PC has now, whether there is nothing left to do)."""
    try:
        if item.action_type == ActionType.REGISTRY_SET:
            state = read_registry_state(item.target)
            if "value" not in state:
                return "Windows default", False
            value = state["value"]
            shown = ", ".join(map(str, value)) if isinstance(value, list) else str(value)
            desired = item.desired_state.get("value")
            # Any threshold at or above installed RAM already groups services.
            reached = value >= desired if item.id == "TUNE-SVCHOST" and isinstance(value, int) else value == desired
            return shown or "(empty)", reached and state["type"] == item.desired_state.get("type")
        if item.action_type == ActionType.SERVICE_CONFIG:
            current = get_service_startup(item.target).value
            if current == "Unknown":
                return "Not installed", True
            desired = str(item.desired_state.get("startup_type", "")).lower()
            return current, STARTUP_RANK.get(current.lower(), 0) <= STARTUP_RANK.get(desired, 0)
        if item.action_type == ActionType.POWER_HIBERNATION:
            enabled = hibernation_enabled()
            return "On" if enabled else "Off", not enabled
        if item.action_type == ActionType.RECYCLE_PATH:
            present = os.path.isdir(item.target)
            return "Present" if present else "Nothing to clean", not present
    except (OSError, ValueError):
        return "Could not be read", False
    return "", False


def build_action_plan(
    profile: HardwareProfile | None = None,
    include_tuning: bool = True,
    include_services: bool = True,
    include_debloat: bool = True,
    include_cleanup: bool = True,
) -> dict[str, Any]:
    prof = profile or detect_hardware_profile()
    items: list[dict[str, Any]] = []
    for item in _catalog(prof, include_tuning, include_services, include_debloat, include_cleanup):
        entry = item.to_dict()
        entry["current"], entry["already_applied"] = _current_state(item)
        entry["blocked_reason"] = str(item.metadata.get("blocked_reason") or "")
        entry["recommended"] = item.id in RECOMMENDED_IDS and not entry["already_applied"] and not entry["blocked_reason"]
        items.append(entry)
    return {
        "version": PLAN_VERSION,
        "created_at": time.time(),
        "is_admin": is_user_admin(),
        "hardware_profile": {
            "ram_bytes": prof.ram_bytes,
            "ram_gb": round(prof.ram_bytes / (1024**3), 1),
            "is_ssd": prof.is_ssd,
            "is_laptop": prof.is_laptop,
            "system_drive": prof.system_drive,
        },
        "total_items": len(items),
        "manifest_sha256": compute_manifest_sha256(items),
        "items": items,
    }


def _set_hibernation(item_id: str, target: str, enable: bool, dry_run: bool = False) -> ActionResult:
    previous = {"enabled": hibernation_enabled()}

    def result(status: ActionStatus, message: str) -> ActionResult:
        return ActionResult(
            item_id=item_id, status=status, target=target, previous_state=previous,
            applied_state={"enabled": enable}, message=message, timestamp=time.time(),
        )

    word = "on" if enable else "off"
    if previous["enabled"] == enable:
        return result(ActionStatus.SKIPPED_ALREADY_CONFIGURED, f"Hibernation is already {word}.")
    if dry_run:
        return result(ActionStatus.SUCCESS, f"Dry run: hibernation would be turned {word}.")
    try:
        done = subprocess.run(
            ["powercfg.exe", "/hibernate", word], capture_output=True, text=True, timeout=30,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return result(ActionStatus.FAILED, f"Could not run powercfg: {exc}")
    if done.returncode != 0:
        return result(ActionStatus.FAILED, (done.stderr or done.stdout).strip() or f"powercfg returned {done.returncode}.")
    return result(ActionStatus.SUCCESS, f"Hibernation turned {word}.")


def _run_item(item: ActionPlanItem, dry_run: bool) -> ActionResult:
    if item.action_type == ActionType.REGISTRY_SET:
        return execute_registry_action(item, dry_run=dry_run)
    if item.action_type == ActionType.SERVICE_CONFIG:
        return configure_service_startup(item, dry_run=dry_run)
    if item.action_type == ActionType.DISM_CLEANUP:
        return execute_dism_cleanup(item, dry_run=dry_run)
    if item.action_type == ActionType.RECYCLE_PATH:
        return execute_cache_cleanup(item, dry_run=dry_run)
    if item.action_type == ActionType.POWER_HIBERNATION:
        return _set_hibernation(item.id, item.target, bool(item.desired_state.get("enabled")), dry_run)
    return ActionResult(
        item_id=item.id, status=ActionStatus.FAILED, target=item.target,
        message=f"Unsupported action type: {item.action_type}", timestamp=time.time(),
    )


def execute_action_plan(
    plan: dict[str, Any],
    dry_run: bool = True,
    confirm: bool = False,
    approved_ids: list[str] | None = None,
    create_restore_point: bool = True,
    session_id: str = "interactive",
    storage_dir: Path | None = None,
) -> dict[str, Any]:
    """Apply approved plan items, recording an undo step for each change as it happens.

    ``approved_ids=None`` means the recommended items; an empty list means nothing. The
    submitted plan only says *which* items to run. What they do always comes from
    ReconSpace's own catalog, so an edited plan cannot write an arbitrary registry value.
    """
    def refuse(error: str, **extra: Any) -> dict[str, Any]:
        return {"success": False, "error": error, "actions": [], **extra}

    if not isinstance(plan, dict) or not plan.get("items"):
        return refuse("Invalid plan")
    submitted = [item for item in plan["items"] if isinstance(item, dict)]
    digest = compute_manifest_sha256(submitted)
    if plan.get("manifest_sha256") != digest:
        return refuse("Manifest hash mismatch (plan was modified)")
    if not dry_run and confirm is not True:
        return refuse("Applying changes needs explicit confirmation.")

    if approved_ids is None:
        approved = {item.get("id") for item in submitted if item.get("recommended")}
    else:
        approved = set(approved_ids)
    trusted = {item.id: item for item in _catalog(detect_hardware_profile())}
    selected: list[tuple[str, ActionPlanItem | None]] = []
    for entry in submitted:
        item_id = str(entry.get("id") or "")
        if item_id in approved:
            item = trusted.get(item_id)
            same = item is not None and entry.get("target") == item.target and entry.get("desired_state") == item.desired_state
            selected.append((item_id, item if same else None))
    if not selected:
        return refuse("Nothing is selected.")

    is_admin = is_user_admin()
    needs_admin = all(item is not None and item.requires_elevation for _, item in selected)
    # Only take a restore point when something beyond plain file cleanup is going to change.
    changes_settings = any(
        item is not None and item.action_type not in (ActionType.RECYCLE_PATH, ActionType.DISM_CLEANUP) for _, item in selected
    )
    safety = check_preflight_safety(
        require_admin=not dry_run and needs_admin,
        create_restore_point=create_restore_point and not dry_run and changes_settings,
        backup_dir=storage_dir,
    )
    if not dry_run and not safety.passed:
        return refuse(f"Pre-flight safety check failed: {safety.reason}", safety_report=safety.__dict__)

    ledger = create_ledger(session_id=session_id, storage_dir=storage_dir)
    ledger_path: str | None = None
    results: list[dict[str, Any]] = []
    for item_id, item in selected:
        if item is None:
            results.append(ActionResult(
                item_id=item_id, status=ActionStatus.REJECTED_SAFETY_POLICY, target="",
                message="This item does not match ReconSpace's own catalog. Refresh the plan and try again.", timestamp=time.time(),
            ).to_dict())
            continue
        blocked = str(item.metadata.get("blocked_reason") or "")
        if blocked:
            result = ActionResult(
                item_id=item.id, status=ActionStatus.REJECTED_SAFETY_POLICY, target=item.target, message=blocked, timestamp=time.time(),
            )
        elif not dry_run and item.requires_elevation and not is_admin:
            result = ActionResult(
                item_id=item.id, status=ActionStatus.SKIPPED_NEEDS_ADMIN, target=item.target,
                message="Needs administrator rights. Restart ReconSpace as administrator to apply it.", timestamp=time.time(),
            )
        else:
            result = _run_item(item, dry_run)
        ledger.record_action(result, action_type=item.action_type)
        results.append(result.to_dict())
        # Save after every change: a crash or power cut must never strand an unrecorded change.
        if not dry_run and result.status == ActionStatus.SUCCESS and ledger.inverse_actions:
            ledger_path = str(ledger.save())

    return {
        "success": True,
        "dry_run": dry_run,
        "ledger_id": ledger.ledger_id,
        "ledger_path": ledger_path,
        "restore_point_created": safety.restore_point_created,
        "registry_backup_created": safety.registry_backup_created,
        "manifest_sha256": digest,
        "total_actions": len(results),
        "actions": results,
    }


def _is_managed_target(action_type: str, target: str) -> bool:
    """Rollback may only touch settings that ReconSpace's own catalog changes."""
    managed = {(item.action_type.value, item.target.lower()) for item in _catalog(detect_hardware_profile(), cleanup=False)}
    # Offered by 1.5; keep its ledgers undoable.
    managed |= {("SERVICE_CONFIG", "wuauserv"), ("POWER_HIBERNATION", "powercfg -h off")}
    return (action_type, target.lower()) in managed


def rollback_action_ledger(ledger_id_or_path: str, storage_dir: Path | None = None, allow_path: bool = False) -> dict[str, Any]:
    """Undo a session's changes, newest first. File paths are accepted only when allow_path is set."""
    folder = storage_dir or Path(os.environ.get("LOCALAPPDATA", ".")) / "ReconSpace" / "ledgers"
    if re.fullmatch(r"[A-Za-z0-9_-]+", ledger_id_or_path or ""):
        path = folder / f"{ledger_id_or_path}.json"
    elif allow_path:
        path = Path(ledger_id_or_path)
    else:
        return {"success": False, "error": "Invalid ledger ID", "results": []}
    if not path.is_file():
        return {"success": False, "error": f"Ledger file not found: {path}", "results": []}
    try:
        ledger = load_ledger(path)
    except (OSError, ValueError, AttributeError) as exc:
        return {"success": False, "error": f"Ledger file could not be read: {exc}", "results": []}
    if not ledger.verify_integrity():
        return {"success": False, "error": "Ledger signature verification failed (file was altered)", "results": []}

    results: list[dict[str, Any]] = []
    for step in ledger.inverse_actions:
        kind, target = str(step.get("action_type")), str(step.get("target", ""))
        if not _is_managed_target(kind, target):
            result = ActionResult(
                item_id=step.get("item_id", ""), status=ActionStatus.REJECTED_SAFETY_POLICY, target=target,
                message="This target is not one ReconSpace manages, so it was not touched.", timestamp=time.time(),
            )
        elif kind == ActionType.REGISTRY_SET.value:
            result = rollback_registry_action(step)
        elif kind == ActionType.SERVICE_CONFIG.value:
            result = rollback_service_action(step)
        else:
            result = _set_hibernation(step.get("item_id", ""), target, bool((step.get("restore_state") or {}).get("enabled", True)))
            if result.status != ActionStatus.FAILED:
                result.status = ActionStatus.ROLLED_BACK
        results.append(result.to_dict())

    undone = sum(r["status"] == ActionStatus.ROLLED_BACK.value for r in results)
    failed = len(results) - undone
    outcome: dict[str, Any] = {
        "success": failed == 0,
        "ledger_id": ledger.ledger_id,
        "total_rolled_back": undone,
        "total_failed": failed,
        "results": results,
    }
    if failed:
        first = next(r for r in results if r["status"] != ActionStatus.ROLLED_BACK.value)
        outcome["error"] = f"{failed} of {len(results)} change(s) could not be undone. First: {first['message']}"
    return outcome


def export_fleet_intune(dest_zip, version: str = PLAN_VERSION):
    return export_intune_package(dest_zip, version=version)


__all__ = [
    "ActionType",
    "ActionStatus",
    "ActionResult",
    "ActionPlanItem",
    "ReversibleLedger",
    "create_ledger",
    "load_ledger",
    "compute_ledger_hash",
    "build_action_plan",
    "execute_action_plan",
    "rollback_action_ledger",
    "export_fleet_intune",
    "list_ledgers",
    "list_action_ledgers",
]

list_action_ledgers = list_ledgers

