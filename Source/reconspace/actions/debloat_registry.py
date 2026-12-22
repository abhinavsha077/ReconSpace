from __future__ import annotations

import re

from .base import ActionPlanItem, ActionType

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
            title="Disable Windows Promotions and Suggested Apps",
            description="Turns off the Content Delivery Manager that installs suggested apps and shows promotional tips.",
            target=r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager\ContentDeliveryAllowed",
            desired_state={"value": 0, "type": "REG_DWORD"},
            estimated_benefit="Eliminates promotional suggestions and sponsored app installs in Windows.",
            requires_elevation=False,
        ))

        items.append(ActionPlanItem(
            id="DEBLOAT-ADVERTISING-ID",
            action_type=ActionType.REGISTRY_SET,
            category="debloat_privacy",
            title="Turn Off the Advertising ID",
            description="Stops apps using a per-user ID to show personalised ads.",
            target=r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo\Enabled",
            desired_state={"value": 0, "type": "REG_DWORD"},
            estimated_benefit="Apps can no longer link your activity for advertising.",
            requires_elevation=False,
        ))

        # Windows 11 ignores BingSearchEnabled on newer builds; this policy covers them.
        items.append(ActionPlanItem(
            id="DEBLOAT-SEARCH-SUGGESTIONS",
            action_type=ActionType.REGISTRY_SET,
            category="debloat_privacy",
            title="Hide Web Suggestions in Windows Search",
            description="Sets the policy that removes online results and suggestions from the Start search box.",
            target=r"HKCU\SOFTWARE\Policies\Microsoft\Windows\Explorer\DisableSearchBoxSuggestions",
            desired_state={"value": 1, "type": "REG_DWORD"},
            estimated_benefit="Start search shows only your apps, files and settings.",
            # Windows lets only administrators write under HKCU\SOFTWARE\Policies.
            requires_elevation=True,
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
