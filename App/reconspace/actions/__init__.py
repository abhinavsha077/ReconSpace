from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

from .base import ActionPlanItem, ActionResult, ActionStatus, ActionType
from .ledger import ReversibleLedger, create_ledger, load_ledger, compute_ledger_hash, list_ledgers
from .safety import check_preflight_safety, PreflightSafetyReport
from .system_tuning import (
    SystemTuningEngine,
    execute_registry_action,
    rollback_registry_action,
    detect_hardware_profile,
    HardwareProfile,
)
from .service_manager import (
    ServiceManagerEngine,
    configure_service_startup,
    rollback_service_action,
)
from .debloat_registry import DebloatRegistryEngine, apply_debloat_to_all_profiles
from .disk_cleanup import DiskCleanupEngine, execute_dism_cleanup, execute_cache_cleanup
from .intune_exporter import export_intune_package


def compute_manifest_sha256(items: list[dict[str, Any]]) -> str:
    tokens = []
    for it in sorted(items, key=lambda x: str(x.get("id", ""))):
        tokens.append(f"{it.get('id')}:{it.get('action_type')}:{it.get('target')}")
    raw = "|".join(tokens).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_action_plan(
    profile: HardwareProfile | None = None,
    include_tuning: bool = True,
    include_services: bool = True,
    include_debloat: bool = True,
    include_cleanup: bool = True,
) -> dict[str, Any]:
    prof = profile or detect_hardware_profile()
    items: list[ActionPlanItem] = []

    if include_tuning:
        items.extend(SystemTuningEngine.generate_plan(prof))
    if include_services:
        items.extend(ServiceManagerEngine.generate_plan())
    if include_debloat:
        items.extend(DebloatRegistryEngine.generate_plan())
    if include_cleanup:
        items.extend(DiskCleanupEngine.generate_plan())

    dict_items = [it.to_dict() for it in items]
    manifest_hash = compute_manifest_sha256(dict_items)

    return {
        "version": "1.5.0",
        "created_at": time.time(),
        "hardware_profile": {
            "ram_bytes": prof.ram_bytes,
            "ram_gb": round(prof.ram_bytes / (1024**3), 1),
            "is_ssd": prof.is_ssd,
            "is_laptop": prof.is_laptop,
            "system_drive": prof.system_drive,
        },
        "total_items": len(dict_items),
        "manifest_sha256": manifest_hash,
        "items": dict_items,
    }


def execute_action_plan(
    plan: dict[str, Any],
    dry_run: bool = True,
    confirm: bool = False,
    approved_ids: list[str] | None = None,
    create_restore_point: bool = True,
    session_id: str = "interactive",
    storage_dir: Path | None = None,
) -> dict[str, Any]:
    """Execute approved plan items safely with restore points and inverse rollback recording."""
    if not isinstance(plan, dict) or not plan.get("items"):
        return {"success": False, "error": "Invalid plan", "actions": []}

    # Verify manifest integrity
    items = plan.get("items") or []
    expected_hash = plan.get("manifest_sha256")
    calc_hash = compute_manifest_sha256(items)
    if expected_hash and calc_hash != expected_hash:
        return {"success": False, "error": "Manifest hash mismatch (plan was modified)", "actions": []}

    approved_set = set(approved_ids or [it["id"] for it in items])

    # Preflight safety check
    safety = check_preflight_safety(
        require_admin=not dry_run,
        create_restore_point=create_restore_point and not dry_run,
        backup_dir=storage_dir,
    )
    if not dry_run and not safety.passed:
        return {
            "success": False,
            "error": f"Pre-flight safety check failed: {safety.reason}",
            "safety_report": safety.__dict__,
            "actions": [],
        }

    ledger = create_ledger(session_id=session_id, storage_dir=storage_dir)
    executed_results: list[dict[str, Any]] = []

    for it_dict in items:
        item_id = it_dict.get("id", "")
        if item_id not in approved_set:
            continue

        item = ActionPlanItem(
            id=item_id,
            action_type=ActionType(it_dict.get("action_type", "COMMAND_EXECUTE")),
            category=it_dict.get("category", ""),
            title=it_dict.get("title", ""),
            description=it_dict.get("description", ""),
            target=it_dict.get("target", ""),
            desired_state=it_dict.get("desired_state", {}),
            estimated_benefit=it_dict.get("estimated_benefit", ""),
            requires_elevation=it_dict.get("requires_elevation", True),
        )

        res: ActionResult
        if item.action_type == ActionType.REGISTRY_SET:
            res = execute_registry_action(item, dry_run=dry_run)
        elif item.action_type == ActionType.SERVICE_CONFIG:
            res = configure_service_startup(item, dry_run=dry_run)
        elif item.action_type == ActionType.DISM_CLEANUP:
            res = execute_dism_cleanup(item, dry_run=dry_run)
        elif item.action_type == ActionType.RECYCLE_PATH:
            res = execute_cache_cleanup(item, dry_run=dry_run)
        elif item.action_type == ActionType.POWER_HIBERNATION:
            if dry_run:
                res = ActionResult(
                    item_id=item.id,
                    status=ActionStatus.SUCCESS,
                    target=item.target,
                    previous_state={"enabled": True},
                    applied_state={"enabled": False},
                    message="Dry run: hibernation would be disabled via powercfg.",
                    timestamp=time.time(),
                )
            else:
                try:
                    subprocess.run(["powercfg.exe", "-h", "off"], capture_output=True, timeout=15)
                    res = ActionResult(
                        item_id=item.id,
                        status=ActionStatus.SUCCESS,
                        target=item.target,
                        previous_state={"enabled": True},
                        applied_state={"enabled": False},
                        message="Desktop hibernation disabled successfully.",
                        timestamp=time.time(),
                    )
                except Exception as exc:
                    res = ActionResult(item_id=item.id, status=ActionStatus.FAILED, target=item.target, message=str(exc))
        else:
            res = ActionResult(
                item_id=item.id,
                status=ActionStatus.FAILED,
                target=item.target,
                message=f"Unsupported action type: {item.action_type}",
            )

        ledger.record_action(res, action_type=item.action_type)
        executed_results.append(res.to_dict())

    # Save ledger if any changes were made
    saved_ledger_path = None
    if not dry_run and ledger.inverse_actions:
        saved_ledger_path = str(ledger.save())

    return {
        "success": True,
        "dry_run": dry_run,
        "ledger_id": ledger.ledger_id,
        "ledger_path": saved_ledger_path,
        "manifest_sha256": calc_hash,
        "total_actions": len(executed_results),
        "actions": executed_results,
    }


def rollback_action_ledger(ledger_id_or_path: str, storage_dir: Path | None = None) -> dict[str, Any]:
    """Roll back applied actions in reverse chronological order from a signed ledger."""
    path = Path(ledger_id_or_path)
    if not path.exists():
        ledger_dir = storage_dir or Path(os.environ.get("LOCALAPPDATA", ".")) / "ReconSpace" / "ledgers"
        path = ledger_dir / f"{ledger_id_or_path}.json"

    if not path.exists():
        return {"success": False, "error": f"Ledger file not found: {path}", "results": []}

    ledger = load_ledger(path)
    if not ledger.verify_integrity():
        return {"success": False, "error": "Ledger signature verification failed (file was altered)", "results": []}

    results: list[dict[str, Any]] = []
    for inv in ledger.inverse_actions:
        a_type = inv.get("action_type")
        res: ActionResult
        if a_type == ActionType.REGISTRY_SET.value or a_type == ActionType.REGISTRY_SET:
            res = rollback_registry_action(inv)
        elif a_type == ActionType.SERVICE_CONFIG.value or a_type == ActionType.SERVICE_CONFIG:
            res = rollback_service_action(inv)
        elif a_type == ActionType.POWER_HIBERNATION.value or a_type == ActionType.POWER_HIBERNATION:
            if os.name == "nt":
                subprocess.run(["powercfg.exe", "-h", "on"], capture_output=True, timeout=15)
            res = ActionResult(
                item_id=inv.get("item_id", ""),
                status=ActionStatus.ROLLED_BACK,
                target=inv.get("target", ""),
                message="Hibernation restored to enabled.",
                timestamp=time.time(),
            )
        else:
            res = ActionResult(
                item_id=inv.get("item_id", ""),
                status=ActionStatus.SKIPPED_ALREADY_CONFIGURED,
                target=inv.get("target", ""),
                message=f"Action type {a_type} is non-reversible.",
                timestamp=time.time(),
            )
        results.append(res.to_dict())

    return {
        "success": True,
        "ledger_id": ledger.ledger_id,
        "total_rolled_back": len(results),
        "results": results,
    }


def export_fleet_intune(dest_zip: Path | str, version: str = "1.5.0") -> Path:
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

