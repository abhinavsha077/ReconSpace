from __future__ import annotations

import enum
import os
import subprocess
import time
import winreg
from typing import Any

from .base import ActionPlanItem, ActionResult, ActionStatus, ActionType

PROTECTED_SERVICES = {
    "AppIDSvc",          # Application Identity / AppLocker
    "WinDefend",          # Microsoft Defender Antivirus
    "MpsSvc",             # Windows Defender Firewall
    "RpcSs",              # Remote Procedure Call
    "RpcEptMapper",       # RPC Endpoint Mapper
    "EventLog",           # Windows Event Log
    "DcomLaunch",         # DCOM Server Process Launcher
    "LSM",                # Local Session Manager
    "ProfSvc",            # User Profile Service
    "SamSs",              # Security Accounts Manager
    "Schedule",           # Task Scheduler
    "SystemEventsBroker", # System Events Broker
    "TimeBrokerSvc",      # Time Broker
    "UserManager",        # User Manager
    "gpsvc",              # Group Policy Client
    "Dhcp",               # DHCP Client
    "Dnscache",           # DNS Client
    "nsi",                # Network Store Interface Service
    "CoreMessagingRegistrar",
}


class ServiceStartupType(str, enum.Enum):
    AUTOMATIC = "Automatic"
    MANUAL = "Manual"
    DISABLED = "Disabled"
    DELAYED_AUTOMATIC = "DelayedAutomatic"
    UNKNOWN = "Unknown"


# Higher means the service starts more readily.
STARTUP_RANK = {"disabled": 0, "manual": 1, "delayedautomatic": 2, "automatic": 3}


def get_service_startup(service_name: str) -> ServiceStartupType:
    """Read service startup type from registry (avoids PowerShell Get-Service delayed-auto limitation)."""
    if os.name != "nt":
        return ServiceStartupType.MANUAL

    key_path = rf"SYSTEM\CurrentControlSet\Services\{service_name}"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as hkey:
            start_val, _ = winreg.QueryValueEx(hkey, "Start")
            delayed = 0
            try:
                delayed, _ = winreg.QueryValueEx(hkey, "DelayedAutostart")
            except FileNotFoundError:
                pass

            if start_val == 2:
                return ServiceStartupType.DELAYED_AUTOMATIC if delayed == 1 else ServiceStartupType.AUTOMATIC
            elif start_val == 3:
                return ServiceStartupType.MANUAL
            elif start_val == 4:
                return ServiceStartupType.DISABLED
    except FileNotFoundError:
        return ServiceStartupType.UNKNOWN
    except Exception:
        pass
    return ServiceStartupType.UNKNOWN


def _set_service_startup_native(service_name: str, startup_type: str) -> tuple[bool, str]:
    """Execute sc.exe config to change service startup type."""
    if os.name != "nt":
        return True, "Simulated service configuration on non-Windows"

    st_lower = startup_type.lower()
    if "delayed" in st_lower:
        cmd = ["sc.exe", "config", service_name, "start=", "delayed-auto"]
    elif "auto" in st_lower:
        cmd = ["sc.exe", "config", service_name, "start=", "auto"]
    elif "manual" in st_lower or "demand" in st_lower:
        cmd = ["sc.exe", "config", service_name, "start=", "demand"]
    elif "disable" in st_lower:
        cmd = ["sc.exe", "config", service_name, "start=", "disabled"]
    else:
        return False, f"Unknown startup type: {startup_type}"

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if res.returncode == 0:
            return True, "Service configured successfully"
        err_msg = res.stderr.strip() or res.stdout.strip()
        if res.returncode == 5 or "Access is denied" in err_msg:
            return False, "Access denied: protected service"
        return False, f"sc.exe exited {res.returncode}: {err_msg}"
    except Exception as exc:
        return False, f"Execution failed: {exc}"


def configure_service_startup(item: ActionPlanItem, dry_run: bool = False) -> ActionResult:
    svc_name = item.target
    desired = item.desired_state.get("startup_type", "Manual")

    # Invariant guard: check protected services
    if svc_name in PROTECTED_SERVICES:
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.SKIPPED_PROTECTED,
            target=svc_name,
            message=f"Service '{svc_name}' is a protected system service and cannot be modified.",
            timestamp=time.time(),
        )

    current = get_service_startup(svc_name)
    current_str = current.value if isinstance(current, ServiceStartupType) else str(current)

    if current_str.lower() == desired.lower():
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.SKIPPED_ALREADY_CONFIGURED,
            target=svc_name,
            previous_state={"startup_type": current_str},
            applied_state={"startup_type": desired},
            message=f"Service '{svc_name}' is already {desired}.",
            timestamp=time.time(),
        )

    if current == ServiceStartupType.UNKNOWN:
        return ActionResult(
            item_id=item.id, status=ActionStatus.SKIPPED_ALREADY_CONFIGURED, target=svc_name,
            message=f"Service '{svc_name}' is not installed on this PC.", timestamp=time.time(),
        )
    if STARTUP_RANK.get(desired.lower(), 0) > STARTUP_RANK.get(current_str.lower(), 0):
        # Example: Remote Registry is Disabled by default; "Manual" would switch it back on.
        return ActionResult(
            item_id=item.id, status=ActionStatus.SKIPPED_ALREADY_CONFIGURED, target=svc_name,
            previous_state={"startup_type": current_str},
            message=f"Service '{svc_name}' is already {current_str}, which starts less than {desired}.", timestamp=time.time(),
        )

    prev_state = {"startup_type": current_str}

    if dry_run:
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.SUCCESS,
            target=svc_name,
            previous_state=prev_state,
            applied_state={"startup_type": desired},
            message=f"Dry run: service '{svc_name}' would be set from {current_str} to {desired}.",
            timestamp=time.time(),
        )

    success, msg = _set_service_startup_native(svc_name, desired)
    if success:
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.SUCCESS,
            target=svc_name,
            previous_state=prev_state,
            applied_state={"startup_type": desired},
            message=f"Service '{svc_name}' configured to {desired}.",
            timestamp=time.time(),
        )
    elif "Access denied" in msg:
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.SKIPPED_PROTECTED,
            target=svc_name,
            previous_state=prev_state,
            message=f"Service '{svc_name}' is protected by Windows PPL / Access Denied.",
            timestamp=time.time(),
        )
    else:
        return ActionResult(
            item_id=item.id,
            status=ActionStatus.FAILED,
            target=svc_name,
            previous_state=prev_state,
            message=f"Failed to configure service '{svc_name}': {msg}",
            timestamp=time.time(),
        )


def rollback_service_action(inverse_record: dict[str, Any]) -> ActionResult:
    svc_name = inverse_record.get("target", "")
    restore_state = inverse_record.get("restore_state", {})
    prev_startup = restore_state.get("startup_type", "Manual")

    success, msg = _set_service_startup_native(svc_name, prev_startup)
    if success:
        return ActionResult(
            item_id=inverse_record.get("item_id", ""),
            status=ActionStatus.ROLLED_BACK,
            target=svc_name,
            message=f"Service '{svc_name}' restored to {prev_startup}.",
            timestamp=time.time(),
        )
    return ActionResult(
        item_id=inverse_record.get("item_id", ""),
        status=ActionStatus.FAILED,
        target=svc_name,
        message=f"Rollback failed for '{svc_name}': {msg}",
        timestamp=time.time(),
    )


class ServiceManagerEngine:
    @staticmethod
    def generate_plan() -> list[ActionPlanItem]:
        items: list[ActionPlanItem] = []

        # Services to set to Disabled (safe consumer/demo/telemetry)
        disabled_targets = [
            ("RetailDemo", "Retail Demo Service - unnecessary on production devices"),
            ("AppVClient", "Application Virtualization Client - unused on typical desktops"),
            ("NetTcpPortSharing", "Port sharing for WCF services - rarely needed"),
            ("DialogBlockingService", "Legacy dialog blocker service"),
            ("UevAgentService", "User Experience Virtualization agent"),
        ]
        for name, desc in disabled_targets:
            items.append(ActionPlanItem(
                id=f"SVC-DIS-{name.upper()}",
                action_type=ActionType.SERVICE_CONFIG,
                category="service_tuning",
                title=f"Disable {name} Service",
                description=desc,
                target=name,
                desired_state={"startup_type": "Disabled"},
                estimated_benefit="Eliminates unnecessary background startup overhead.",
                requires_elevation=True,
            ))

        # Services to set to Demand/Manual (start on demand only, never autorun)
        demand_targets = [
            ("Fax", "Fax service"),
            ("MapsBroker", "Downloaded Maps Manager"),
            ("WebClient", "WebDAV client service"),
            ("WerSvc", "Windows Error Reporting Service"),
            ("wisvc", "Windows Insider Service"),
            ("XblAuthManager", "Xbox Live Auth Manager"),
            ("XboxNetApiSvc", "Xbox Live Networking Service"),
            ("bthserv", "Bluetooth Support Service"),
            ("PrintNotify", "Printer Notifications"),
            ("SEMgrSvc", "Payment and NFC / Secure Element Manager"),
            ("RemoteRegistry", "Remote Registry Service"),
        ]
        for name, desc in demand_targets:
            items.append(ActionPlanItem(
                id=f"SVC-DEM-{name.upper()}",
                action_type=ActionType.SERVICE_CONFIG,
                category="service_tuning",
                title=f"Set {name} to Demand (Manual)",
                description=f"{desc} - runs only when explicitly invoked by an application.",
                target=name,
                desired_state={"startup_type": "Manual"},
                estimated_benefit="Saves RAM and CPU cycles during normal workstation operation.",
                requires_elevation=True,
            ))

        # Services to set to Delayed-Auto (delay startup so login is fast)
        delayed_targets = [
            ("WSearch", "Windows Search Indexer"),
        ]
        for name, desc in delayed_targets:
            items.append(ActionPlanItem(
                id=f"SVC-DEL-{name.upper()}",
                action_type=ActionType.SERVICE_CONFIG,
                category="service_tuning",
                title=f"Set {name} to Delayed Automatic",
                description=f"{desc} - delays startup until after user desktop interactive login.",
                target=name,
                desired_state={"startup_type": "DelayedAutomatic"},
                estimated_benefit="Accelerates Windows desktop startup and login responsiveness.",
                requires_elevation=True,
            ))

        return items
