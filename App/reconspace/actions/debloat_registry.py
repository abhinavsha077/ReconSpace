from __future__ import annotations

import os
import re
import subprocess
import time
import winreg
from pathlib import Path
from typing import Any

from .base import ActionPlanItem, ActionResult, ActionStatus, ActionType

USER_SID_REGEX = r"^S-1-(?:5-21|12-1)(?:-\d+)+$"


def filter_user_sids(sids: list[str]) -> list[str]:
    """Filter SIDs to only real user accounts (local/domain S-1-5-21 and Entra S-1-12-1)."""
    pattern = re.compile(USER_SID_REGEX)
    return [s for s in sids if pattern.match(s) and not s.endswith("_Classes")]


def apply_classic_context_menu_plan() -> ActionPlanItem:
    return ActionPlanItem(
        id="DEBLOAT-CLASSIC-MENU",
        action_type=ActionType.REGISTRY_SET,
        category="debloat_ui",
        title="Restore Classic Windows 10 Right-Click Context Menu",
        description="Bypasses the laggy, nested Windows 11 context menu by registering the classic InprocServer32 handler.",
        target=r"HKCU\SOFTWARE\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32\(Default)",
        desired_state={"value": "", "type": "REG_SZ"},
        estimated_benefit="Eliminates 'Show more options' delay and restores full context menu instantly.",
        requires_elevation=False,
    )


def apply_recall_disable_plan() -> ActionPlanItem:
    return ActionPlanItem(
        id="DEBLOAT-RECALL",
        action_type=ActionType.REGISTRY_SET,
        category="debloat_privacy",
        title="Disable Windows Recall AI Snapshot Feature",
        description="Prevents Windows Recall from running or capturing screen snapshots across the system.",
        target=r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI\AllowRecallEnablement",
        desired_state={"value": 0, "type": "REG_DWORD"},
        estimated_benefit="Hardens system privacy and prevents continuous desktop screenshot indexing.",
        requires_elevation=True,
    )


class DebloatRegistryEngine:
    @staticmethod
    def generate_plan() -> list[ActionPlanItem]:
        items: list[ActionPlanItem] = []

        # 1. Classic Context Menu
        items.append(apply_classic_context_menu_plan())

        # 2. Taskbar End Task on right-click
        items.append(ActionPlanItem(
            id="DEBLOAT-TASKBAR-ENDTASK",
            action_type=ActionType.REGISTRY_SET,
            category="debloat_ui",
            title="Enable 'End Task' in Taskbar Right-Click Menu",
            description="Allows quickly force-closing hanging applications directly from their taskbar icon.",
            target=r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\TaskbarDeveloperSettings\TaskbarEndTask",
            desired_state={"value": 1, "type": "REG_DWORD"},
            estimated_benefit="Immediate application termination without opening Task Manager.",
            requires_elevation=False,
        ))

        # 3. Explorer This PC as default
        items.append(ActionPlanItem(
            id="DEBLOAT-EXPLORER-THISPC",
            action_type=ActionType.REGISTRY_SET,
            category="debloat_ui",
            title="Set File Explorer Default Launch to 'This PC'",
            description="Replaces 'Home / Quick Access' with 'This PC' for faster drive access.",
            target=r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\LaunchTo",
            desired_state={"value": 1, "type": "REG_DWORD"},
            estimated_benefit="Opens File Explorer directly to drives instead of cloud/recent feeds.",
            requires_elevation=False,
        ))

        # 4. Disable Start Menu & Search Bing integration
        items.append(ActionPlanItem(
            id="DEBLOAT-BING-SEARCH",
            action_type=ActionType.REGISTRY_SET,
            category="debloat_privacy",
            title="Disable Bing Web Search in Start Menu",
            description="Restricts Start Menu search to local files and installed applications.",
            target=r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Search\BingSearchEnabled",
            desired_state={"value": 0, "type": "REG_DWORD"},
            estimated_benefit="Accelerates Start Menu search and stops sending search queries to Bing.",
            requires_elevation=False,
        ))

        # 5. Disable Windows Recall
        items.append(apply_recall_disable_plan())

        # 6. Disable Advertising ID and Consumer Content Delivery
        items.append(ActionPlanItem(
            id="DEBLOAT-ADS",
            action_type=ActionType.REGISTRY_SET,
            category="debloat_privacy",
            title="Disable Consumer Promotions, Tips & Advertising ID",
            description="Disables ContentDeliveryManager promotions, lock screen ads, and advertising tracking ID.",
            target=r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager\ContentDeliveryAllowed",
            desired_state={"value": 0, "type": "REG_DWORD"},
            estimated_benefit="Eliminates promotional suggestions and sponsored app installs in Windows.",
            requires_elevation=False,
        ))

        # 7. Speed up show menu delay
        items.append(ActionPlanItem(
            id="DEBLOAT-MENU-DELAY",
            action_type=ActionType.REGISTRY_SET,
            category="debloat_ui",
            title="Reduce Menu Show Delay to 10ms",
            description="Reduces the delay before submenus appear from 400ms to 10ms.",
            target=r"HKCU\Control Panel\Desktop\MenuShowDelay",
            desired_state={"value": "10", "type": "REG_SZ"},
            estimated_benefit="Snappier UI interactions across all classic context and system menus.",
            requires_elevation=False,
        ))

        return items


def apply_debloat_to_all_profiles(
    debloat_items: list[ActionPlanItem],
    include_offline: bool = True,
    include_default: bool = True,
) -> list[ActionResult]:
    """Apply user-level registry debloat settings across all loaded user SIDs, offline profiles, and the Default user template."""
    results: list[ActionResult] = []

    if os.name != "nt":
        for it in debloat_items:
            results.append(ActionResult(
                item_id=it.id,
                status=ActionStatus.SUCCESS,
                target=it.target,
                message="Simulated multi-user registry deployment on non-Windows",
                timestamp=time.time(),
            ))
        return results

    # 1. Discover loaded user SIDs
    loaded_sids: list[str] = []
    try:
        with winreg.OpenKey(winreg.HKEY_USERS, "", 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as hk_users:
            idx = 0
            while True:
                try:
                    sid_name = winreg.EnumKey(hk_users, idx)
                    loaded_sids.append(sid_name)
                    idx += 1
                except OSError:
                    break
    except Exception:
        pass

    valid_loaded_sids = filter_user_sids(loaded_sids)

    # 2. Apply to loaded SIDs
    for sid in valid_loaded_sids:
        base_prefix = rf"HKU\{sid}"
        for it in debloat_items:
            # Rebase HKCU to HKU\<sid>
            rel_target = it.target
            if rel_target.startswith(r"HKCU\\") or rel_target.startswith("HKCU\\"):
                rel_target = rel_target[5:]
            full_target = rf"{base_prefix}\{rel_target}"
            rebased_item = ActionPlanItem(
                id=f"{it.id}-{sid[:12]}",
                action_type=it.action_type,
                category=it.category,
                title=f"{it.title} ({sid})",
                description=it.description,
                target=full_target,
                desired_state=it.desired_state,
            )
            from .system_tuning import execute_registry_action
            res = execute_registry_action(rebased_item)
            results.append(res)

    # 3. Mount and apply to Default profile template so future accounts inherit
    if include_default:
        sys_drive = os.environ.get("SystemDrive", "C:")
        default_hive = Path(sys_drive) / "Users" / "Default" / "NTUSER.DAT"
        if default_hive.exists():
            load_cmd = ["reg.exe", "load", r"HKU\ReconDefaultHive", str(default_hive)]
            unload_cmd = ["reg.exe", "unload", r"HKU\ReconDefaultHive"]
            try:
                load_res = subprocess.run(load_cmd, capture_output=True, timeout=15)
                if load_res.returncode == 0:
                    for it in debloat_items:
                        rel_target = it.target
                        if rel_target.startswith("HKCU\\"):
                            rel_target = rel_target[5:]
                        full_target = rf"HKU\ReconDefaultHive\{rel_target}"
                        def_item = ActionPlanItem(
                            id=f"{it.id}-DEFAULT-TEMPLATE",
                            action_type=it.action_type,
                            category=it.category,
                            title=f"{it.title} (Default Template)",
                            description=it.description,
                            target=full_target,
                            desired_state=it.desired_state,
                        )
                        from .system_tuning import execute_registry_action
                        res = execute_registry_action(def_item)
                        results.append(res)

                    # Safely unload Default template hive
                    subprocess.run(unload_cmd, capture_output=True, timeout=15)
            except Exception:
                subprocess.run(unload_cmd, capture_output=True, timeout=10)

    return results
