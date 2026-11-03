from __future__ import annotations

import ctypes
import os
import platform
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable

try:
    import winreg
    HAVE_WINREG = True
except ImportError:
    winreg = None
    HAVE_WINREG = False

from .catalog import get_catalog_hash, get_profile_manifest, get_rules_for_profile
from .evaluator import evaluate_rule
from .models import (
    BenchmarkReport,
    EvidenceItem,
)
from .scoring import compute_scores

IS_WINDOWS = os.name == "nt"


def is_admin_elevated() -> bool:
    """Return True if the current process is running with elevated administrator rights."""
    if not IS_WINDOWS:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def collect_system_context() -> dict[str, Any]:
    """Capture OS family, build, edition, architecture, elevation, and domain membership."""
    ctx: dict[str, Any] = {
        "os_name": platform.system(),
        "os_version": platform.version(),
        "os_release": platform.release(),
        "architecture": platform.machine(),
        "is_elevated": is_admin_elevated(),
        "os_family": "non-windows",
        "build_number": 0,
        "edition": "Standard",
        "is_domain_joined": False,
    }

    if not IS_WINDOWS:
        return ctx

    # Detect Windows 11 vs 10
    # Windows 11 has build >= 22000
    try:
        build_str = platform.version().split(".")[-1]
        build_num = int(build_str)
        ctx["build_number"] = build_num
        if build_num >= 22000:
            ctx["os_family"] = "windows11"
        else:
            ctx["os_family"] = "windows10"
    except Exception:
        ctx["os_family"] = "windows11" if "11" in platform.release() else "windows10"

    # Detect domain membership via PowerShell / CIM query if accessible
    try:
        cmd = [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-CimInstance Win32_ComputerSystem).PartOfDomain",
        ]
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=3,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if res.returncode == 0:
            ctx["is_domain_joined"] = "true" in res.stdout.strip().lower()
    except Exception:
        pass

    return ctx


def collect_registry_probe(probe: dict[str, Any], scan_id: str) -> EvidenceItem:
    """Read an exact registry value via native winreg."""
    probe_id = probe["id"]
    now_iso = datetime.now(timezone.utc).isoformat()

    if not HAVE_WINREG or not IS_WINDOWS:
        return EvidenceItem(
            id=probe_id,
            collector_id="winreg",
            target=f"{probe.get('hive')}\\{probe.get('key')}\\{probe.get('value_name')}",
            value=None,
            status="unsupported",
            collected_at=now_iso,
            details="winreg is only available on native Windows platforms.",
        )

    hive_name = probe.get("hive", "HKLM")
    key_path = probe.get("key", "")
    value_name = probe.get("value_name", "")
    view = probe.get("view", "64")

    hives = {
        "HKLM": winreg.HKEY_LOCAL_MACHINE,
        "HKCU": winreg.HKEY_CURRENT_USER,
        "HKCR": winreg.HKEY_CLASSES_ROOT,
        "HKU": winreg.HKEY_USERS,
    }
    hkey_root = hives.get(hive_name, winreg.HKEY_LOCAL_MACHINE)

    access_mask = winreg.KEY_READ
    if view == "64":
        access_mask |= getattr(winreg, "KEY_WOW64_64KEY", 0)
    elif view == "32":
        access_mask |= getattr(winreg, "KEY_WOW64_32KEY", 0)

    target_desc = f"{hive_name}\\{key_path}\\{value_name}"
    start_t = time.perf_counter()

    try:
        with winreg.OpenKey(hkey_root, key_path, 0, access_mask) as key_handle:
            val, val_type = winreg.QueryValueEx(key_handle, value_name)
            elapsed_ms = (time.perf_counter() - start_t) * 1000.0
            return EvidenceItem(
                id=probe_id,
                collector_id="winreg",
                target=target_desc,
                value=val,
                status="observed",
                collected_at=now_iso,
                duration_ms=round(elapsed_ms, 2),
            )
    except FileNotFoundError:
        elapsed_ms = (time.perf_counter() - start_t) * 1000.0
        return EvidenceItem(
            id=probe_id,
            collector_id="winreg",
            target=target_desc,
            value=None,
            status="absent",
            collected_at=now_iso,
            duration_ms=round(elapsed_ms, 2),
            details="Registry key or value does not exist.",
        )
    except PermissionError:
        elapsed_ms = (time.perf_counter() - start_t) * 1000.0
        return EvidenceItem(
            id=probe_id,
            collector_id="winreg",
            target=target_desc,
            value=None,
            status="denied",
            collected_at=now_iso,
            duration_ms=round(elapsed_ms, 2),
            details="Access Denied reading registry key.",
        )
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start_t) * 1000.0
        return EvidenceItem(
            id=probe_id,
            collector_id="winreg",
            target=target_desc,
            value=None,
            status="error",
            collected_at=now_iso,
            duration_ms=round(elapsed_ms, 2),
            details=f"{type(exc).__name__}: {exc}",
        )


def collect_cim_probe(probe: dict[str, Any], scan_id: str, is_elevated: bool) -> EvidenceItem:
    """Collect fixed CIM/WMI metrics via PowerShell."""
    probe_id = probe["id"]
    collector_id = probe.get("collector_id", "")
    now_iso = datetime.now(timezone.utc).isoformat()

    if not IS_WINDOWS:
        return EvidenceItem(
            id=probe_id,
            collector_id=collector_id,
            target=collector_id,
            value=None,
            status="unsupported",
            collected_at=now_iso,
            details="WMI/CIM is only available on native Windows platforms.",
        )

    start_t = time.perf_counter()

    # Pre-crafted, fixed scripts for each collector ID
    if collector_id == "deviceguard":
        script = (
            "$dg = Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue; "
            "if ($dg) { @{ VirtualizationBasedSecurityStatus = [int]$dg.VirtualizationBasedSecurityStatus; "
            "SecurityServicesRunning = @($dg.SecurityServicesRunning) } | ConvertTo-Json -Compress } else { '{}' }"
        )
    elif collector_id == "defender":
        script = (
            "$stat = Get-MpComputerStatus -ErrorAction SilentlyContinue; "
            "$av = Get-CimInstance -Namespace root\\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue; "
            "$thirdParty = $false; "
            "if ($av) { foreach ($p in $av) { if ($p.displayName -notlike '*Windows Defender*' -and $p.displayName -notlike '*Microsoft Defender*') { $thirdParty = $true } } }; "
            "if ($stat) { @{ RealTimeProtectionEnabled = [bool]$stat.RealTimeProtectionEnabled; "
            "AMRunningMode = [string]$stat.AMRunningMode; "
            "AntivirusSignatureAgeDays = [int]$stat.AntivirusSignatureAge; "
            "ThirdPartyAVActive = [bool]$thirdParty } | ConvertTo-Json -Compress } "
            "else { @{ RealTimeProtectionEnabled = $false; ThirdPartyAVActive = [bool]$thirdParty } | ConvertTo-Json -Compress }"
        )
    elif collector_id == "tpm":
        if not is_elevated:
            return EvidenceItem(
                id=probe_id,
                collector_id=collector_id,
                target="Win32_Tpm",
                value=None,
                status="denied",
                collected_at=now_iso,
                details="TPM WMI namespace (root\\cimv2\\Security\\MicrosoftTpm) requires administrator privilege.",
            )
        script = (
            "$tpm = Get-CimInstance -Namespace root\\cimv2\\Security\\MicrosoftTpm -ClassName Win32_Tpm -ErrorAction SilentlyContinue; "
            "if ($tpm) { @{ IsEnabled_InitialValue = [bool]$tpm.IsEnabled_InitialValue; "
            "IsActivated_InitialValue = [bool]$tpm.IsActivated_InitialValue } | ConvertTo-Json -Compress } else { '{}' }"
        )
    elif collector_id == "bitlocker":
        if not is_elevated:
            return EvidenceItem(
                id=probe_id,
                collector_id=collector_id,
                target="Win32_EncryptableVolume",
                value=None,
                status="denied",
                collected_at=now_iso,
                details="BitLocker WMI namespace requires administrator privilege.",
            )
        script = (
            "$bl = Get-CimInstance -Namespace root\\cimv2\\Security\\MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter \"DriveLetter = 'C:'\" -ErrorAction SilentlyContinue; "
            "if ($bl) { @{ ProtectionStatus = [int]$bl.ProtectionStatus } | ConvertTo-Json -Compress } else { '{}' }"
        )
    else:
        return EvidenceItem(
            id=probe_id,
            collector_id=collector_id,
            target=collector_id,
            value=None,
            status="unsupported",
            collected_at=now_iso,
            details=f"Unknown CIM collector ID: {collector_id}",
        )

    try:
        cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        elapsed_ms = (time.perf_counter() - start_t) * 1000.0

        if res.returncode == 0 and res.stdout.strip():
            import json
            try:
                data = json.loads(res.stdout.strip())
                return EvidenceItem(
                    id=probe_id,
                    collector_id=collector_id,
                    target=collector_id,
                    value=data,
                    status="observed",
                    collected_at=now_iso,
                    duration_ms=round(elapsed_ms, 2),
                )
            except Exception:
                pass

        return EvidenceItem(
            id=probe_id,
            collector_id=collector_id,
            target=collector_id,
            value={},
            status="absent",
            collected_at=now_iso,
            duration_ms=round(elapsed_ms, 2),
            details=res.stderr.strip() if res.stderr else "Empty result from CIM query.",
        )
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start_t) * 1000.0
        return EvidenceItem(
            id=probe_id,
            collector_id=collector_id,
            target=collector_id,
            value=None,
            status="error",
            collected_at=now_iso,
            duration_ms=round(elapsed_ms, 2),
            details=f"{type(exc).__name__}: {exc}",
        )


def collect_native_probe(probe: dict[str, Any], scan_id: str) -> EvidenceItem:
    """Collect native SAM account policies or user states."""
    probe_id = probe["id"]
    collector_id = probe.get("collector_id", "")
    now_iso = datetime.now(timezone.utc).isoformat()

    if not IS_WINDOWS:
        return EvidenceItem(
            id=probe_id,
            collector_id=collector_id,
            target=collector_id,
            value=None,
            status="unsupported",
            collected_at=now_iso,
            details="Native SAM collectors are only available on Windows.",
        )

    start_t = time.perf_counter()

    if collector_id == "sam_accounts":
        # Parse 'net accounts' and 'net user Guest'
        data: dict[str, Any] = {
            "min_password_length": 0,
            "lockout_threshold": 0,
            "guest_account_active": False,
        }
        try:
            # 1. net accounts
            res = subprocess.run(
                ["net.exe", "accounts"],
                capture_output=True,
                text=True,
                timeout=3,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    lower = line.lower()
                    if "minimum password length" in lower or "mindestl" in lower:
                        parts = line.split(":")
                        if len(parts) >= 2:
                            try:
                                data["min_password_length"] = int(parts[-1].strip())
                            except ValueError:
                                pass
                    elif "lockout threshold" in lower or "sperrschwelle" in lower:
                        parts = line.split(":")
                        if len(parts) >= 2:
                            val_str = parts[-1].strip().lower()
                            if val_str not in ("never", "nie", "0", ""):
                                try:
                                    data["lockout_threshold"] = int(val_str)
                                except ValueError:
                                    pass

            # 2. net user Guest
            res_guest = subprocess.run(
                ["net.exe", "user", "Guest"],
                capture_output=True,
                text=True,
                timeout=3,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if res_guest.returncode == 0:
                for line in res_guest.stdout.splitlines():
                    if "account active" in line.lower() or "konto aktiv" in line.lower():
                        parts = line.split()
                        if len(parts) >= 2:
                            data["guest_account_active"] = parts[-1].strip().lower() in ("yes", "ja")

            elapsed_ms = (time.perf_counter() - start_t) * 1000.0
            return EvidenceItem(
                id=probe_id,
                collector_id=collector_id,
                target="SAM",
                value=data,
                status="observed",
                collected_at=now_iso,
                duration_ms=round(elapsed_ms, 2),
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start_t) * 1000.0
            return EvidenceItem(
                id=probe_id,
                collector_id=collector_id,
                target="SAM",
                value=data,
                status="error",
                collected_at=now_iso,
                duration_ms=round(elapsed_ms, 2),
                details=f"{type(exc).__name__}: {exc}",
            )

    return EvidenceItem(
        id=probe_id,
        collector_id=collector_id,
        target=collector_id,
        value=None,
        status="unsupported",
        collected_at=now_iso,
        details=f"Unknown native collector: {collector_id}",
    )


def collect_command_probe(probe: dict[str, Any], scan_id: str, is_elevated: bool) -> EvidenceItem:
    """Collect fixed command metrics like auditpol."""
    probe_id = probe["id"]
    collector_id = probe.get("collector_id", "")
    now_iso = datetime.now(timezone.utc).isoformat()

    if not IS_WINDOWS:
        return EvidenceItem(
            id=probe_id,
            collector_id=collector_id,
            target=collector_id,
            value=None,
            status="unsupported",
            collected_at=now_iso,
            details="Command collectors are only available on Windows.",
        )

    start_t = time.perf_counter()

    if collector_id == "auditpol":
        if not is_elevated:
            return EvidenceItem(
                id=probe_id,
                collector_id="auditpol",
                target="Logon",
                value=None,
                status="denied",
                collected_at=now_iso,
                details="auditpol requires administrator privilege (error 0x00000522 un-elevated).",
            )
        try:
            res = subprocess.run(
                ["auditpol.exe", "/get", "/subcategory:Logon"],
                capture_output=True,
                text=True,
                timeout=4,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            elapsed_ms = (time.perf_counter() - start_t) * 1000.0
            data = {"Logon": "No Auditing"}
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    if "logon" in line.lower():
                        data["Logon"] = line.strip()
            return EvidenceItem(
                id=probe_id,
                collector_id="auditpol",
                target="Logon",
                value=data,
                status="observed",
                collected_at=now_iso,
                duration_ms=round(elapsed_ms, 2),
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start_t) * 1000.0
            return EvidenceItem(
                id=probe_id,
                collector_id="auditpol",
                target="Logon",
                value=None,
                status="error",
                collected_at=now_iso,
                duration_ms=round(elapsed_ms, 2),
                details=f"{type(exc).__name__}: {exc}",
            )

    return EvidenceItem(
        id=probe_id,
        collector_id=collector_id,
        target=collector_id,
        value=None,
        status="unsupported",
        collected_at=now_iso,
        details=f"Unknown command collector: {collector_id}",
    )


def run_benchmark_audit(
    profile_ids: list[str],
    mode: str = "effective",  # "effective" or "conformance"
    include_elevated: bool = False,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> BenchmarkReport:
    """Execute a read-only benchmark audit across selected profiles."""
    scan_id = str(uuid.uuid4())
    report_id = f"rpt_{int(time.time())}_{scan_id[:8]}"
    start_time = time.perf_counter()
    created_at = datetime.now(timezone.utc).isoformat()

    context = collect_system_context()
    is_elevated = context.get("is_elevated", False) and include_elevated

    # Collect rules for all requested profiles
    requested_profiles = list(profile_ids) if profile_ids else ["cis-win11-v3-l1"]
    active_manifests = [get_profile_manifest(pid) for pid in requested_profiles]
    active_manifests = [m for m in active_manifests if m is not None]

    # Gather distinct rules
    all_rules_to_run: dict[str, tuple[dict[str, Any], str]] = {}
    for pid in requested_profiles:
        rules = get_rules_for_profile(pid)
        for r in rules:
            if r["id"] not in all_rules_to_run:
                all_rules_to_run[r["id"]] = (r, pid)

    total_rules = len(all_rules_to_run)
    evidence_map: dict[str, EvidenceItem] = {}

    if progress_callback:
        progress_callback({
            "phase": "starting",
            "completed": 0,
            "total": total_rules,
            "scan_id": scan_id,
        })

    # Step 1: Collect all required probe evidence (batching / caching per probe id)
    completed_count = 0
    for rid, (rule, pid) in all_rules_to_run.items():
        if cancel_event and cancel_event.is_set():
            break

        for probe in rule.get("probes", []):
            probe_id = probe["id"]
            if probe_id in evidence_map:
                continue

            kind = probe.get("kind")
            ev: EvidenceItem
            if kind == "registry":
                ev = collect_registry_probe(probe, scan_id)
            elif kind == "cim":
                ev = collect_cim_probe(probe, scan_id, is_elevated)
            elif kind == "native":
                ev = collect_native_probe(probe, scan_id)
            elif kind == "command":
                ev = collect_command_probe(probe, scan_id, is_elevated)
            else:
                ev = EvidenceItem(
                    id=probe_id,
                    collector_id="unknown",
                    target="",
                    value=None,
                    status="unsupported",
                    collected_at=datetime.now(timezone.utc).isoformat(),
                )
            evidence_map[probe_id] = ev

        completed_count += 1
        if progress_callback and completed_count % 3 == 0:
            progress_callback({
                "phase": "collecting",
                "completed": completed_count,
                "total": total_rules,
                "scan_id": scan_id,
                "current_rule": rule.get("title", rid),
            })

    # Step 2: Evaluate each rule
    assessments = []
    terminal_status = "complete"

    if cancel_event and cancel_event.is_set():
        terminal_status = "cancelled"

    for rid, (rule, pid) in all_rules_to_run.items():
        if cancel_event and cancel_event.is_set():
            terminal_status = "cancelled"
            break

        res = evaluate_rule(
            rule=rule,
            profile_id=pid,
            context=context,
            evidence_map=evidence_map,
            mode=mode,
            is_elevated=is_elevated,
        )
        assessments.append(res)

    scores = compute_scores(assessments)
    elapsed_ms = (time.perf_counter() - start_time) * 1000.0

    return BenchmarkReport(
        schema_version="1.0.0",
        engine_version="1.0.0",
        catalog_hash=get_catalog_hash(),
        scoring_version="1.0.0",
        report_id=report_id,
        scan_id=scan_id,
        created_at=created_at,
        completed_at=datetime.now(timezone.utc).isoformat(),
        duration_ms=round(elapsed_ms, 2),
        mode=mode,
        status=terminal_status,
        context=context,
        profiles=requested_profiles,
        scores=scores,
        assessments=assessments,
        evidence=evidence_map,
        collector_diagnostics={
            "probes_executed": len(evidence_map),
            "is_elevated": is_elevated,
            "mode": mode,
        },
        limitations=[
            "Read-only diagnostic audit. Does not constitute formal regulatory certification.",
            "Inherent OS defaults reflect tested Windows 11 factory baselines.",
            "Checks requiring administrator privileges are presented neutrally without lowering compliance score.",
        ],
    )
