from __future__ import annotations

import argparse
import errno
import io
import json
import ntpath
import os
import secrets
import sys
import threading
import time
import webbrowser
from functools import lru_cache
from importlib.resources import files
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

from . import __version__
from .ai_advisor import (
    AIProviderConfig,
    ai_review_to_json,
    build_advisor_prompt,
    detect_available_clis,
    query_ai_advisor,
)
from .debloat import (
    apply_debloat_tweak,
    generate_powershell_recipe,
    get_tweak_status,
    list_all_tweaks,
)
from .maintenance import get_all_maintenance_status, get_ram_info, purge_standby_ram, run_maintenance_task
from .duplicates import DuplicateScanCancelled
from .windows_collectors import start_detached
from .engine import AuditConfig, PROFILE_DEFAULTS, run_audit
from .runner import empty_recycle_bin, execute_action_pipeline, protect_last_copies, query_recycle_bin, recording
from .scanner import ScanCancelled
from . import apps, careactions, carehost, history, keeplist, quickclean, restore, smartcare, startup
from .actions import (
    build_action_plan,
    execute_action_plan,
    rollback_action_ledger,
    export_fleet_intune,
    list_action_ledgers,
)
from .benchmark.models import report_from_dict
from .benchmark import (
    build_remediation_plan,
    export_findings_csv,
    export_report_html,
    export_report_json,
    get_catalog_manifests,
    run_benchmark_audit,
)


def _scope_contains(root: str, candidate: str) -> bool:
    """Return True when candidate is a strict descendant of root.

    Use Windows path semantics for drive-letter/UNC paths even when tests run on a
    non-Windows host; otherwise use the host path implementation.
    """
    windowsish = bool(ntpath.splitdrive(root)[0] or ntpath.splitdrive(candidate)[0] or root.startswith("\\\\") or candidate.startswith("\\\\"))
    pathmod = ntpath if windowsish else os.path
    r = pathmod.normcase(pathmod.normpath(root))
    c = pathmod.normcase(pathmod.normpath(candidate))
    if c == r:
        return False
    try:
        return pathmod.commonpath([r, c]) == r
    except ValueError:
        return False


def _scope_equal_or_contains(root: str, candidate: str) -> bool:
    windowsish = bool(ntpath.splitdrive(root)[0] or ntpath.splitdrive(candidate)[0] or root.startswith("\\") or candidate.startswith("\\"))
    pathmod = ntpath if windowsish else os.path
    r = pathmod.normcase(pathmod.normpath(root))
    c = pathmod.normcase(pathmod.normpath(candidate))
    return c == r or _scope_contains(root, candidate)


class AuditState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.running = False
        self.progress: dict = {"phase": "idle"}
        self.report: dict | None = None
        self.error: str = ""
        self.cancel_event = threading.Event()

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "running": self.running,
                "progress": dict(self.progress),
                "has_report": self.report is not None,
                "error": self.error,
            }


STATE = AuditState()
TOKEN = secrets.token_urlsafe(24)
EXECUTE_CLEANUP_ROUTE = "/api/execute-cleanup"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
# One change to the PC at a time, whichever screen asked for it.
CHANGE_LOCK = threading.Lock()


def _forget_recycled(report: dict, recycled: set[str]) -> None:
    """Drop cleaned files from the stored report so a page reload does not list them again."""
    def gone(path: object) -> bool:
        return os.path.normcase(str(path or "")) in recycled

    for section in ("findings", "top_files", "top_directories"):
        report[section] = [row for row in report.get(section) or [] if not gone(row.get("path"))]
    groups = []
    for group in report.get("duplicates") or []:
        group["paths"] = [path for path in group.get("paths") or [] if not gone(path)]
        group["recyclable_paths"] = [path for path in group.get("recyclable_paths") or [] if not gone(path)]
        if len(group["paths"]) > 1:
            groups.append(group)
    report["duplicates"] = groups


def _restart_as_admin() -> tuple[bool, str]:
    """Ask Windows to start a second, elevated copy. Windows shows its own approval prompt."""
    if os.name != "nt":
        return False, "Administrator restart is available on Windows only."
    import ctypes

    script = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    program, where = sys.executable, "tab"
    desktop = os.environ.get("RECONSPACE_DESKTOP_EXE", "")
    if os.path.isfile(desktop):
        program, arguments, where = desktop, "--elevated", "window"
    elif getattr(sys, "frozen", False):
        arguments = "serve"
    elif script.lower().endswith(".pyz"):
        arguments = f'"{script}" serve'
    else:
        arguments = "-m reconspace serve"
    folder = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code = ctypes.windll.shell32.ShellExecuteW(None, "runas", program, arguments, folder if os.path.isdir(folder) else None, 1)
    if code <= 32:
        return False, "Windows did not start ReconSpace as administrator. The prompt may have been declined."
    return True, f"ReconSpace is opening as administrator in a new {where}. You can close this one."


class CareState:
    """The latest Smart Care scan."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.running = False
        self.progress: dict = {"phase": "idle"}
        self.result: smartcare.SmartScanResult | None = None
        self.error = ""
        self.cleaned: list[str] = []
        self.cancel_event = threading.Event()

    def snapshot(self) -> dict:
        with self.lock:
            return {"running": self.running, "progress": self.progress, "has_result": self.result is not None, "error": self.error, "cleaned": self.cleaned}

    def report_cleaned(self, item_ids: list[str]) -> None:
        with self.lock:
            self.cleaned = item_ids

    def _report(self, progress: dict) -> None:
        with self.lock:
            self.progress = progress

    def start(self) -> bool:
        with self.lock:
            if self.running:
                return False
            self.running, self.error, self.progress = True, "", {"phase": "smart_scan"}
            self.cancel_event.clear()
        threading.Thread(target=self._scan, daemon=True, name="ReconSpaceSmartCare").start()
        return True

    def _scan(self) -> None:
        result, error, phase = None, "", "done"
        try:
            result = smartcare.run_smart_scan(self._report, self.cancel_event.is_set)
        except smartcare.SmartScanCancelled:
            phase = "cancelled"
        except Exception as exc:  # shown on the page
            error, phase = f"The scan stopped: {type(exc).__name__}: {exc}", "failed"
        with self.lock:
            self.result = result or self.result
            self.running, self.error, self.progress = False, error, {"phase": phase}


CARE = CareState()


class BenchmarkState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.running = False
        self.progress: dict = {"phase": "idle"}
        self.report: dict | None = None
        self.reports_history: dict[str, dict] = {}
        self.plans: dict[str, dict] = {}
        self.error: str = ""
        self.scan_id: str | None = None
        self.cancel_event = threading.Event()

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "running": self.running,
                "progress": dict(self.progress),
                "has_report": self.report is not None,
                "current_report_id": self.report.get("report_id") if self.report else None,
                "error": self.error,
                "scan_id": self.scan_id,
            }


BENCHMARK_STATE = BenchmarkState()


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number is not allowed: {value}")


def _request_path(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string path")
    text = value.strip().strip('"').strip("'").strip()
    if not text:
        raise ValueError(f"{label} must not be empty")
    if len(text) > 32767 or "\x00" in text:
        raise ValueError(f"{label} is not a valid local path")
    if len(text) == 2 and text[0].isalpha() and text[1] == ":":
        text += "\\"
    return os.path.abspath(os.path.expandvars(os.path.expanduser(text)))


def _sample_preview_report() -> dict[str, object]:
    return {
        "version": __version__,
        "profile": "deep",
        "root": "C:\\",
        "summary": {
            "reclaimable_bytes": 14_850_000_000,
            "reclaimable_breakdown": {
                "system_cache": 4_200_000_000,
                "delivery_optimization": 3_500_000_000,
                "crash_dumps": 1_850_000_000,
                "recycle_bin": 2_100_000_000,
                "developer_artifacts": 3_200_000_000,
            },
            "total_files": 412_000,
            "total_dirs": 48_000,
        },
        "findings": [
            {
                "id": "sample-hibernation",
                "category": "system_cache",
                "severity": "info",
                "title": "Hibernation File (Dism++ style)",
                "detail": "hiberfil.sys is 16 GiB. Reduced hibernation could reclaim 8 GiB.",
                "reclaimable_bytes": 8_589_934_592,
            }
        ],
        "system_inventory": {
            "os": "Windows 11 Pro 64-bit",
            "hibernation_pagefile": {"hibernation_enabled": True, "hiberfil_size_bytes": 17179869184},
            "battery_health": {"has_battery": True, "wear_level_percent": 4.5},
        },
    }


def _html() -> str:
    logo = "data:image/svg+xml," + quote(files("reconspace").joinpath("assets", "logo.svg").read_text(encoding="utf-8").strip())
    profiles = json.dumps({k: v for k, v in PROFILE_DEFAULTS.items()}, separators=(",", ":"))
    return r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>ReconSpace — Windows Storage Intelligence</title>
<link rel="icon" href="__LOGO__" />
<style>__CARE_CSS__</style>
</head>
<body data-page="care">
<!-- Icons. They take the colour of the text around them. -->
<svg style="position:absolute;width:0;height:0" aria-hidden="true"><defs>
<g id="cmm-ico-smart" fill="currentColor"><rect x="2.500" y="3.500" width="19" height="13.500" rx="2.800" opacity=".42"/><path d="M9.500 18.300h5l.600 2.500H8.900z"/><path d="M12 5.300c.700 3.200 1.700 4.200 4.900 4.900-3.200.700-4.200 1.700-4.900 4.900-.700-3.200-1.700-4.200-4.900-4.900 3.200-.700 4.200-1.700 4.900-4.900z"/></g>
<g id="cmm-ico-clean" fill="currentColor"><path d="M20.700 2.800a2 2 0 0 1 .4 2.700l-4.600 6-2.900-2.300 4.700-6a2 2 0 0 1 2.400-.400z"/><path d="M12.600 9.900l4.300 3.400c-.300 4-2.600 7.300-6.600 8.300-3.100-.300-6-1.700-7.900-3.700 4.400-1.200 7.700-4 10.200-8z" opacity=".5"/></g>
<g id="cmm-ico-protection" fill="currentColor"><path d="M12 2c2.500 1.800 5 2.500 8.200 2.700v6.800c0 5-3.200 8.400-8.200 10.500-5-2.100-8.200-5.500-8.200-10.500V4.700C7 4.500 9.500 3.800 12 2z" opacity=".42"/><path d="M12 7.200a2.700 2.700 0 0 0-1.400 5l-.700 3.900h4.200l-.700-3.900A2.700 2.700 0 0 0 12 7.200z"/></g>
<g id="cmm-ico-performance" fill="currentColor"><rect x="4.300" y="4.300" width="15.400" height="15.400" rx="3.800" transform="rotate(45 12 12)" opacity=".42"/><path d="M13.400 5.500L7.700 13h3.500l-.800 5.500 5.900-7.700h-3.600z"/></g>
<g id="cmm-ico-applications" fill="currentColor"><rect x="3" y="3" width="8.200" height="8.200" rx="2.400"/><rect x="12.800" y="3" width="8.200" height="8.200" rx="2.400" opacity=".5"/><rect x="3" y="12.800" width="8.200" height="8.200" rx="2.400" opacity=".5"/><rect x="12.800" y="12.800" width="8.200" height="8.200" rx="2.400"/></g>
<g id="cmm-ico-clutter" fill="currentColor"><rect x="8.500" y="2.500" width="12" height="15.500" rx="2.500" opacity=".45"/><path d="M6 6.500h6l4.500 4.500v8a2.500 2.500 0 0 1-2.500 2.500H6A2.500 2.500 0 0 1 3.500 19V9A2.500 2.500 0 0 1 6 6.500z"/></g>
<g id="cmm-ico-tools" fill="currentColor"><path d="M9.500 3.500h5A2.500 2.500 0 0 1 17 6v1.500h-2V6a.500.500 0 0 0-.500-.500h-5A.500.500 0 0 0 9 6v1.500H7V6a2.500 2.500 0 0 1 2.500-2.500z"/><rect x="2.500" y="7.500" width="19" height="5.500" rx="1.800"/><path d="M3.500 14.500h6V16h5v-1.500h6V18a2.500 2.500 0 0 1-2.500 2.500H6A2.500 2.500 0 0 1 3.500 18z" opacity=".5"/></g>
<g id="cmm-ico-activity" fill="currentColor"><circle cx="12" cy="12" r="9.500" opacity=".42"/><path d="M12 6.800v5.500l3.600 2.100" fill="none" stroke="currentColor" stroke-width="2.200" stroke-linecap="round" stroke-linejoin="round"/></g>
<g id="cmm-ico-settings" fill="currentColor"><circle cx="12" cy="12" r="8.500" fill="none" stroke="currentColor" stroke-width="3.400" stroke-dasharray="3.338 3.338" opacity=".5"/><circle cx="12" cy="12" r="5.200" fill="none" stroke="currentColor" stroke-width="3.600"/></g>
<g id="cmm-ico-manage" fill="currentColor"><path d="M7.300 6.200a8 8 0 1 0 9.400 0" fill="none" stroke="currentColor" stroke-width="2.600" stroke-linecap="round" opacity=".6"/><path d="M12 3v8" stroke="currentColor" stroke-width="2.600" stroke-linecap="round"/></g>
<g id="cmm-ico-opt" fill="currentColor"><path d="M3.500 6.500h17M3.500 12h17M3.500 17.500h17" stroke="currentColor" stroke-width="2.200" stroke-linecap="round" opacity=".45"/><circle cx="8.500" cy="6.500" r="2.700"/><circle cx="15.500" cy="12" r="2.700"/><circle cx="10" cy="17.500" r="2.700"/></g>
<g id="cmm-ico-benchmark" fill="currentColor"><rect x="3.500" y="3" width="17" height="18.500" rx="3.500" opacity=".42"/><path d="M8 12.500l2.800 2.800L16.200 9.500" fill="none" stroke="currentColor" stroke-width="2.400" stroke-linecap="round" stroke-linejoin="round"/></g>
<g id="cmm-ico-home" fill="currentColor"><circle cx="10.500" cy="10.500" r="6.600" fill="currentColor" fill-opacity=".28" stroke="currentColor" stroke-width="2.200"/><path d="M15.600 15.600l5 5" stroke="currentColor" stroke-width="2.800" stroke-linecap="round"/></g>
<g id="cmm-ico-reports" fill="currentColor"><rect x="3.500" y="12.500" width="4.600" height="8.500" rx="1.600" opacity=".5"/><rect x="9.700" y="8" width="4.600" height="13" rx="1.600" opacity=".75"/><rect x="15.900" y="3" width="4.600" height="18" rx="1.600"/></g>
<g id="cmm-ico-ai" fill="currentColor"><path d="M10 4.500c1.100 5.300 2.700 6.900 8 8-5.300 1.100-6.900 2.700-8 8-1.100-5.300-2.700-6.900-8-8 5.300-1.100 6.900-2.700 8-8z"/><path d="M18.500 2c.500 2.400 1.200 3.100 3.500 3.500-2.300.500-3 1.200-3.500 3.500-.500-2.300-1.200-3-3.500-3.500 2.300-.400 3-1.100 3.500-3.500z" opacity=".6"/></g>
</defs></svg>

<div class="wrap">

<header class="hero">
  <div class="brand">
    <h1>
      <span class="logo-icon" aria-hidden="true"></span>
      <span>ReconSpace</span>
      <span class="version-badge">v__VERSION__</span>
    </h1>
  </div>
  <nav class="rail-nav" aria-label="Main navigation">
    <span id="railSelection" class="rail-selection" aria-hidden="true"></span>
    <button type="button" class="rail-item" data-page="care"><span class="rail-icon"></span><span>Smart Care</span></button>
    <button type="button" class="rail-item" data-page="cleanup"><span class="rail-icon"></span><span>Cleanup</span></button>
    <button type="button" class="rail-item" data-page="protection"><span class="rail-icon"></span><span>Protection</span></button>
    <button type="button" class="rail-item" data-page="performance"><span class="rail-icon"></span><span>Performance</span></button>
    <button type="button" class="rail-item" data-page="applications"><span class="rail-icon"></span><span>Applications</span></button>
    <button type="button" class="rail-item" data-page="clutter"><span class="rail-icon"></span><span>My Clutter</span></button>
    <span class="rail-label"></span>
    <button type="button" class="rail-item" data-page="tools"><span class="rail-icon"></span><span>My Tools</span></button>
    <button type="button" class="rail-item" data-page="activity"><span class="rail-icon"></span><span>My Activity</span></button>
    <button type="button" class="rail-item" data-page="settings"><span class="rail-icon"></span><span>Settings</span></button>
  </nav>
</header>

<main class="workspace">
<div class="workspace-head">
  <div>
    <button type="button" class="care-back" id="toolsBack" onclick="navigatePage('tools')">‹ My Tools</button>
    <h1 id="pageTitle">Full audit</h1>
  </div>
  <div class="workspace-actions"><label class="motion-choice" for="motionPreference">Motion<select id="motionPreference" onchange="CareMotion.setPreference(this.value)"><option value="system">System</option><option value="full">Full</option><option value="reduced">Reduced</option></select></label><button class="secondary zoom-control" type="button" aria-label="Zoom out" onclick="setZoom(-.05)">−</button><button class="secondary zoom-readout" id="zoomReadout" type="button" aria-label="Reset zoom" onclick="setZoom(0)">100%</button><button class="secondary zoom-control" type="button" aria-label="Zoom in" onclick="setZoom(.05)">+</button></div>
</div>

<div id="moduleIntro" class="hidden"></div>
<nav id="flowNavigation" class="flow-navigation hidden" aria-label="Review navigation"></nav>
<div id="flowContent" class="hidden"></div>
<dialog id="flowDialog" aria-label="Review and scan confirmation"></dialog>
<div class="panel" id="scanComposer">
  <div class="smart-stage">
    <div class="smart-copy">
      <span class="smart-eyebrow">A little care goes a long way</span>
      <h2>Your PC.<br><span class="cmm-aurora-text">A clearer picture.</span></h2>
      <p>Discover what takes up space, understand your system, and review what deserves a closer look.</p><div class="intro-features"><button class="intro-feature" onclick="navigatePage('cleanup')"><span>◷</span><span>Understand your storage</span></button><button class="intro-feature" onclick="navigatePage('performance')"><span>↗</span><span>Explore your system activity</span></button><button class="intro-feature" onclick="navigatePage('protection')"><span>◇</span><span>Review trust and protection</span></button></div>
    </div>
    <div class="care-visual" data-parallax aria-hidden="true">
      <span class="scene-halo"></span><span class="scene-ring ring-one"></span><span class="scene-ring ring-two"></span>
      <div class="parallax-object"><img class="desktop-art" src="/assets/care-smart.webp" alt="" fetchpriority="high" width="400" height="350"></div>
    </div>
  </div>
  <div id="welcomeActions" class="welcome-actions">
    <button type="button" class="scope-choice" onclick="navigatePage('settings')"><span id="scopeSummary">C:\ · Deep audit</span><span>Change scope ›</span></button>
    <p class="welcome-note">An audit only reads. Short on space? <button type="button" class="link-button" onclick="navigatePage('care')">Use Smart Care</button></p>
  </div>
  <div class="care-strip" aria-label="Smart Audit coverage">
    <div class="care-tile cleanup" tabindex="0" role="button" onclick="navigatePage('cleanup')">
      <span class="care-tile-icon"><svg viewBox="0 0 24 24" width="24" height="24"><use href="#cmm-ico-clean"/></svg></span>
      <div><b>Cleanup</b><small>Files &amp; storage</small></div>
      <span class="care-tile-status">Ready</span>
    </div>
    <div class="care-tile protection" tabindex="0" role="button" onclick="navigatePage('protection')">
      <span class="care-tile-icon"><svg viewBox="0 0 24 24" width="24" height="24"><use href="#cmm-ico-protection"/></svg></span>
      <div><b>Protection</b><small>Trust &amp; security</small></div>
      <span class="care-tile-status">Ready</span>
    </div>
    <div class="care-tile performance" tabindex="0" role="button" onclick="navigatePage('performance')">
      <span class="care-tile-icon"><svg viewBox="0 0 24 24" width="24" height="24"><use href="#cmm-ico-performance"/></svg></span>
      <div><b>Performance</b><small>Processes &amp; startup</small></div>
      <span class="care-tile-status">Ready</span>
    </div>
    <div class="care-tile applications" tabindex="0" role="button" onclick="navigatePage('applications')">
      <span class="care-tile-icon"><svg viewBox="0 0 24 24" width="24" height="24"><use href="#cmm-ico-applications"/></svg></span>
      <div><b>Applications</b><small>Installed software</small></div>
      <span class="care-tile-status">Ready</span>
    </div>
    <div class="care-tile clutter" tabindex="0" role="button" onclick="navigatePage('clutter')">
      <span class="care-tile-icon"><svg viewBox="0 0 24 24" width="24" height="24"><use href="#cmm-ico-clutter"/></svg></span>
      <div><b>My Clutter</b><small>Large &amp; duplicate files</small></div>
      <span class="care-tile-status">Ready</span>
    </div>
    <div class="care-tile ai" tabindex="0" role="button" onclick="navigatePage('ai')" title="Open AI Audit Advisor">
      <span class="care-tile-icon"><svg viewBox="0 0 24 24" width="24" height="24"><use href="#cmm-ico-ai"/></svg></span>
      <div><b>AI Advisor</b><small>Intelligent review</small></div>
      <span class="care-tile-status" id="homeAiStatus">Ready</span>
    </div>
  </div>
  <div class="setup-label"><span>Choose what to scan</span><span>Everything stays on this PC</span></div>
  <div class="controls">
    <div class="field">
      <label for="root">Scan root</label>
      <input id="root" type="text" value="C:\" spellcheck="false" autocomplete="off" aria-describedby="rootHelp" />
      <div class="quick-chips">
        <button type="button" class="chip" onclick="setRoot('C:\\')">C:\</button>
        <button type="button" class="chip" onclick="setRoot('D:\\')">D:\</button>
        <button type="button" class="chip" onclick="setRoot('%USERPROFILE%')">%USERPROFILE%</button>
        <button type="button" class="chip" onclick="setRoot('%LOCALAPPDATA%')">%LOCALAPPDATA%</button>
        <button type="button" class="chip" onclick="setRoot('%PROGRAMDATA%')">%PROGRAMDATA%</button>
      </div>
      <div id="rootHelp" class="small" style="margin-top:4px">Local drive or directory to inspect.</div>
    </div>
    <div class="field">
      <label for="profile">Profile</label>
      <select id="profile">
        <option value="quick">Quick (fast triage)</option>
        <option value="standard">Standard (balanced)</option>
        <option value="deep" selected>Deep (recommended)</option>
        <option value="forensics">Forensics (full evidence)</option>
      </select>
    </div>
    <div class="field">
      <label for="dupmin">Duplicate threshold</label>
      <select id="dupmin">
        <option value="">Profile default</option>
        <option value="32">32 MB</option>
        <option value="64">64 MB</option>
        <option value="128">128 MB</option>
        <option value="256">256 MB</option>
        <option value="512">512 MB</option>
        <option value="1024">1 GB</option>
      </select>
    </div>
    <div id="scanSlot"><button id="scan" type="button"><span class="scan-play">▶</span><span>Scan</span></button></div>
    <button id="cancel" type="button" class="dangerish" disabled>Cancel scan</button>
    <div class="ai-strip" style="grid-column:1/-1;display:flex;align-items:center;justify-content:space-between;padding:10px 14px;background:rgba(118,74,87,0.12);border:1px solid rgba(118,74,87,0.3);border-radius:12px;margin-top:4px">
      <label style="display:flex;align-items:center;gap:10px;cursor:pointer;font-size:12px">
        <input type="checkbox" id="autoAiReview" checked>
        <span><b>✦ Auto-Generate AI Audit Review</b> upon scan completion (offline heuristic or configured cloud LLM)</span>
      </label>
      <button type="button" class="secondary" style="font-size:11px;padding:3px 10px" onclick="navigatePage('ai')">Configure AI</button>
    </div>
  </div>

  <details class="advanced">
    <summary>Advanced scope and evidence controls</summary>
    <div class="twocol" style="margin-top:10px">
      <div class="field">
        <label for="exclude">Explicit exclusions — one absolute path per line</label>
        <textarea id="exclude" spellcheck="false" placeholder="Leave empty for full reachable-root reconnaissance"></textarea>
        <div class="small">Excluded paths receive no scan coverage and are recorded as a limitation.</div>
      </div>
      <div class="field">
        <label for="keep">Protected / keep paths — one absolute path per line</label>
        <textarea id="keep" spellcheck="false" placeholder="Keep visible, but count no reclaimable bytes"></textarea>
        <div class="small">Findings remain visible; reclaim accounting is zeroed and safe labels are downgraded.</div>
      </div>
    </div>
    <div class="field" style="margin-top:10px">
      <label for="rulePacks">Additional JSON rule packs — one local absolute path per line</label>
      <textarea id="rulePacks" spellcheck="false" placeholder="Optional metadata-only rule packs"></textarea>
      <div class="small">Rule packs are validated JSON match rules. They cannot execute code or commands.</div>
    </div>
    <div style="display:flex;gap:18px;flex-wrap:wrap;margin-top:12px;color:var(--text-muted);font-size:12px">
      <label><input id="statefulHash" type="checkbox" style="width:auto;margin-right:7px">Hash VM/forensic/dump files for duplicates</label>
      <label><input id="signatureHashes" type="checkbox" style="width:auto;margin-right:7px">SHA-256 selected persistence binaries</label>
      <label><input id="noSignatures" type="checkbox" style="width:auto;margin-right:7px">Skip Authenticode evidence</label>
      <label><input id="noPermissions" type="checkbox" style="width:auto;margin-right:7px">Skip owner/ACL evidence</label>
      <label><input id="noProcesses" type="checkbox" style="width:auto;margin-right:7px">Skip active processes</label>
      <label><input id="noPrefetch" type="checkbox" style="width:auto;margin-right:7px">Skip Prefetch metadata</label>
    </div>
  </details>
</div>

<!-- Live Audit Execution Monitor (Always Visible & Informative) -->
<div class="monitor-card" id="liveMonitor">
  <div class="scan-spotlight"><div class="scan-orbit"><div class="scan-orbit-ring"></div><span id="scanOrbitIcon"></span></div><span class="smart-eyebrow">Getting to know your PC</span><h2 id="scanHeadline">A little care, in progress.</h2><p id="scanPhase">Preparing your audit…</p><p id="slowDiskHint" class="small hidden">This is a hard disk. An administrator scan reads its file list directly, which is usually much faster. <button type="button" class="link-button" onclick="restartAsAdmin()">Restart as administrator</button></p><button id="cancelSpotlight" type="button" class="secondary" disabled onclick="document.querySelector('#cancel').click()">Stop audit</button></div>
  <div class="monitor-top">
    <div class="monitor-status">
      <span id="statusPill" class="status-pill idle">
        <span class="pulse-dot"></span>
        <span id="statusBadgeText">Ready</span>
      </span>
      <div class="status" style="margin:0">
        <span id="status" role="status" aria-live="polite">Idle — ready to audit.</span>
      </div>
    </div>
    <div class="monitor-metrics">
      <div class="metric-box">
        <span>⏱ Elapsed:</span>
        <b id="elapsedTimer">00:00</b>
      </div>
      <div class="metric-box">
        <span id="heartbeatDot" class="pulse-heartbeat"></span>
        <span id="heartbeatText">Engine Standby</span>
      </div>
      <div id="profileHint" class="small"></div>
    </div>
  </div>

  <!-- 7-Stage Visual Pipeline Stepper -->
  <div class="stepper-wrap">
    <div class="stepper-title">Audit Pipeline Stages</div>
    <div class="stepper" id="pipelineStepper">
      <div class="step-node pending" id="step-0">
        <div class="step-header"><span class="step-idx">1/7</span><span class="step-badge">Pending</span></div>
        <div class="step-name">Filesystem</div>
        <div class="step-desc">Directory tree & metadata</div>
      </div>
      <div class="step-node pending" id="step-1">
        <div class="step-header"><span class="step-idx">2/7</span><span class="step-badge">Pending</span></div>
        <div class="step-name">Duplicates</div>
        <div class="step-desc">Fingerprints & projects</div>
      </div>
      <div class="step-node pending" id="step-2">
        <div class="step-header"><span class="step-idx">3/7</span><span class="step-badge">Pending</span></div>
        <div class="step-name">Applications</div>
        <div class="step-desc">Installed apps & startup</div>
      </div>
      <div class="step-node pending" id="step-3">
        <div class="step-header"><span class="step-idx">4/7</span><span class="step-badge">Pending</span></div>
        <div class="step-name">System Deep</div>
        <div class="step-desc">41 Windows collectors</div>
      </div>
      <div class="step-node pending" id="step-4">
        <div class="step-header"><span class="step-idx">5/7</span><span class="step-badge">Pending</span></div>
        <div class="step-name">Processes</div>
        <div class="step-desc">Process context & owner</div>
      </div>
      <div class="step-node pending" id="step-5">
        <div class="step-header"><span class="step-idx">6/7</span><span class="step-badge">Pending</span></div>
        <div class="step-name">Code Trust</div>
        <div class="step-desc">Signatures & ACL security</div>
      </div>
      <div class="step-node pending" id="step-6">
        <div class="step-header"><span class="step-idx">7/7</span><span class="step-badge">Pending</span></div>
        <div class="step-name">Ownership</div>
        <div class="step-desc">Correlation & review plan</div>
      </div>
    </div>
  </div>

  <!-- Progress Bar -->
  <div class="progress-container">
    <div class="progress-labels">
      <span id="activeDetailText" class="progress-detail">Ready to start audit</span>
      <span id="progressPct" class="progress-pct">0%</span>
    </div>
    <div id="progress" class="progress" role="progressbar" aria-label="Audit progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0">
      <i id="progressBar"></i>
    </div>
  </div>

  <div id="reassuranceNote" class="reassurance-note hidden"></div>

  <!-- Real-time Event Console Feed -->
  <div class="activity-card">
    <details id="activityDetails">
      <summary class="activity-header">
        <span>LIVE ACTIVITY STREAM (CLICK TO TOGGLE)</span>
        <span id="activityCount">0 events logged</span>
      </summary>
      <div class="activity-feed" id="activityFeed">
        <div class="activity-row"><span class="t">[00:00]</span><span class="m">ReconSpace engine ready. Select scan root and click Start Audit.</span></div>
      </div>
    </details>
  </div>
</div>

<div id="error" class="panel notice error hidden" role="alert"></div>
<section id="careResults" class="hidden" aria-label="Audit overview"></section>

<div id="summary" class="hidden">
  <div class="grid" id="metrics"></div>

  <div class="panel result-toolbar" style="margin-top:14px">
    <div style="display:flex;justify-content:space-between;gap:12px;align-items:center;flex-wrap:wrap">
      <div>
        <b style="font-size:16px">Audit Results &amp; Intelligence</b>
        <div class="small">Recommendations are evidence, not authorization. Reclaimable estimates still require manual review and approval.</div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="secondary" id="exportPlan">Export approval plan (.md)</button>
        <button class="secondary" id="export">Export report JSON</button>
      </div>
    </div>
  </div>

  <div class="panel">
    <div class="tabs" role="tablist" aria-label="Audit result sections" aria-orientation="vertical">
      <button type="button" class="tab active" role="tab" aria-selected="true" data-view="overview">Overview</button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="cleanup_hub">Cleanup Hub</button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="protection_hub">Protection Hub</button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="performance_hub">Performance Hub</button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="applications_hub">Applications Hub</button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="clutter_hub">My Clutter Hub</button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="plan">Action plan <span class="tab-count" id="count-plan">0</span></button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="ai_review">✦ AI Advisor</button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="findings">Findings <span class="tab-count" id="count-findings">0</span></button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="dirs">Folders <span class="tab-count" id="count-dirs">0</span></button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="files">Files <span class="tab-count" id="count-files">0</span></button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="duplicates">Duplicates <span class="tab-count" id="count-duplicates">0</span></button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="tooling">Dev / cyber <span class="tab-count" id="count-tooling">0</span></button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="apps">Applications <span class="tab-count" id="count-apps">0</span></button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="ownership">Ownership <span class="tab-count" id="count-ownership">0</span></button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="processes">Processes <span class="tab-count" id="count-processes">0</span></button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="trust">Trust <span class="tab-count" id="count-trust">0</span></button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="permissions">Permissions <span class="tab-count" id="count-permissions">0</span></button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="startup">Startup <span class="tab-count" id="count-startup">0</span></button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="services">Services <span class="tab-count" id="count-services">0</span></button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="tasks">Tasks <span class="tab-count" id="count-tasks">0</span></button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="health">Coverage</button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="system">System inventory <span class="tab-count" id="count-system">0</span></button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="compare">Compare</button>
      <button type="button" class="tab" role="tab" aria-selected="false" data-view="notes">Safety</button>
    </div>
    <div id="view" role="tabpanel" aria-labelledby="audit-tab-overview" tabindex="0"></div>
  </div>
</div>

</main>
</div>

<script>
const PROFILE_DEFAULTS=__PROFILES__;
__CARE_MOTION__
__SPACE_LENS__
__CARE_FLOW__
__BENCHMARK_JS__
__OPTIMIZER_JS__
__QUICK_CLEAN_JS__
const token=(()=>{const supplied=new URLSearchParams(location.search).get('token')||'';try{if(supplied)sessionStorage.setItem('rs_session',supplied);return supplied||sessionStorage.getItem('rs_session')||'';}catch{return supplied;}})();
if(token)history.replaceState(null,'',location.pathname+location.hash);
let REPORT=null,currentView='overview',previousReport=null,pollFailures=0;
let currentPage='home';

function cmmIcon(name, size=20, extraClass=''){
  name={cleanup:'clean',quick:'clean',care:'smart',optimizer:'opt'}[name]||name;
  return `<svg class="cmm-icon ${extraClass}" viewBox="0 0 24 24" width="${size}" height="${size}" aria-hidden="true"><use href="#cmm-ico-${name}"/></svg>`;
}

const PAGES={
 home:{title:'Full audit',icon:cmmIcon('smart',24),description:'A clear picture of your PC, in one scan.',views:['overview','ai_review','plan','health']},
 care:{title:'Smart Care',icon:cmmIcon('smart',24),description:'',views:[]},
 tools:{title:'My Tools',icon:cmmIcon('tools',24),description:'',views:[]},
 activity:{title:'My Activity',icon:cmmIcon('activity',24),description:'',views:[]},
 quick:{title:'Quick Clean',icon:cmmIcon('clean',24),description:'Clear temporary files and app caches in seconds. No scan needed.',views:[]},
 manage:{title:'Apps & Startup',icon:cmmIcon('applications',24),description:'Choose what starts with Windows and uninstall what you no longer need.',views:[]},
 cleanup:{title:'Cleanup',icon:cmmIcon('clean',24),description:'Find storage candidates and understand what can be reviewed for cleanup.',views:['cleanup_hub','findings','dirs','files','tooling']},
 protection:{title:'Protection',icon:cmmIcon('protection',24),description:'Inspect publisher signatures, permissions, and persistence evidence.',views:['protection_hub','trust','permissions','startup','services','tasks']},
 benchmark:{title:'Benchmark',icon:cmmIcon('protection',24),description:'Compare your Windows security settings with published baselines.',views:[]},
 optimizer:{title:'Optimizer',icon:cmmIcon('optimizer',24),description:'Windows tweaks for speed and privacy. Each one shows what it changes.',views:[]},
 performance:{title:'Performance',icon:cmmIcon('performance',24),description:'See running processes and what starts with Windows.',views:['performance_hub','processes','startup','services','tasks']},
 applications:{title:'Applications',icon:cmmIcon('applications',24),description:'Explore installed software and the files associated with each application.',views:['applications_hub','apps','ownership']},
 clutter:{title:'My Clutter',icon:cmmIcon('clutter',24),description:'Review exact duplicates, large files, and folders taking up space.',views:['clutter_hub','duplicates','files','dirs']},
 reports:{title:'Reports',icon:cmmIcon('reports',24),description:'Review recommendations, inspect coverage, compare reports, and export your evidence.',views:['plan','ai_review','health','system','compare','notes','overview']},
 ai:{title:'AI Advisor',icon:cmmIcon('ai',24),description:'A second opinion on your audit, with safety notes.',views:['ai_review']},
 settings:{title:'Settings',icon:cmmIcon('settings',24),description:'Choose a scan root, depth, exclusions, and evidence options.',views:[]}
};

function getOptimizerDashboardHtml(){
  return `<div class="optimizer-container">
    <div class="optimizer-hero">
      <div class="optimizer-hw-card">
        <span class="hw-title">Physical Memory</span>
        <span id="optHwRam" class="hw-val">-- GB RAM</span>
        <span id="optHwRamSub" class="hw-sub">SvcHost split: --</span>
      </div>
      <div class="optimizer-hw-card">
        <span class="hw-title">Form Factor</span>
        <span id="optHwFormFactor" class="hw-val">--</span>
        <span id="optHwFormFactorSub" class="hw-sub">--</span>
      </div>
      <div class="optimizer-hw-card">
        <span class="hw-title">Storage Drive</span>
        <span id="optHwDrive" class="hw-val">--</span>
        <span class="hw-sub">Where Windows is installed</span>
      </div>
      <div class="optimizer-hw-card">
        <span class="hw-title">Safety Status</span>
        <span id="optHwSafety" class="hw-val">Checking...</span>
        <span class="hw-sub">Changes are recorded so you can undo them</span>
      </div>
    </div>

    <div class="optimizer-tasks" id="optimizerTasks" aria-label="Quick fixes"></div>

    <div class="optimizer-toolbar">
      <div class="optimizer-toolbar-group">
        <div class="optimizer-pill-group">
          <button type="button" class="optimizer-pill active" data-category="all">All <span id="optCount_all"></span></button>
          <button type="button" class="optimizer-pill" data-category="system_tuning">Tuning <span id="optCount_system_tuning"></span></button>
          <button type="button" class="optimizer-pill" data-category="services">Services <span id="optCount_services"></span></button>
          <button type="button" class="optimizer-pill" data-category="debloat_registry">Debloat &amp; Privacy <span id="optCount_debloat_registry"></span></button>
          <button type="button" class="optimizer-pill" data-category="disk_cleanup">Disk Cleanup <span id="optCount_disk_cleanup"></span></button>
        </div>
        <input type="text" id="optimizerSearchInput" class="optimizer-search" placeholder="Search optimizations...">
      </div>

      <div class="optimizer-toolbar-group">
        <button type="button" id="optimizerSimulateBtn" class="secondary" style="font-size:11px;">
          Preview changes
        </button>
        <button type="button" id="optimizerApplyBtn" class="primary" style="font-size:11px;font-weight:700;">
          Apply selected
        </button>
        <button type="button" id="optimizerRollbackBtn" class="secondary" style="font-size:11px;">
          Undo history
        </button>
        <button type="button" id="optimizerExportBtn" class="secondary" style="font-size:11px;">
          Export for Intune
        </button>
      </div>
    </div>

    <div class="optimizer-table-wrap">
      <div class="optimizer-table-header">
        <div style="display:flex;align-items:center;gap:10px;">
          <input type="checkbox" id="optimizerSelectAllCheck" class="optimizer-checkbox" aria-label="Select all available optimizations">
          <span style="font-weight:600;">Optimization Action</span>
        </div>
        <div id="optSelectedCounter">-- selected</div>
      </div>
      <div id="optimizerList" class="optimizer-list">
        <div style="padding:28px;text-align:center;color:var(--text-dim);">Loading action plan...</div>
      </div>
    </div>

    <div id="optimizerDrawerBackdrop" class="optimizer-drawer-backdrop" onclick="window.OptimizerUI.closeDrawer()"></div>
    <div id="optimizerDrawer" class="optimizer-drawer">
      <div class="optimizer-drawer-header">
        <h3 id="optimizerDrawerTitle">Action Details</h3>
        <button type="button" class="optimizer-close-btn" onclick="window.OptimizerUI.closeDrawer()">&times;</button>
      </div>
      <div id="optimizerDrawerContent"></div>
    </div>
  </div>`;
}

function getBenchmarkDashboardHtml(){
  return `<div class="benchmark-container">
  <div class="benchmark-toolbar">
    <div class="benchmark-toolbar-group">
      <select id="benchmarkProfileSelect" aria-label="Benchmark profile" class="benchmark-select">
        <option value="cis-win11-v3-l1">CIS Windows 11 Workstation v3.0.0 (Level 1)</option>
        <option value="ms-win11-24h2">Microsoft Windows 11 24H2 Baseline (SCT)</option>
        <option value="disa-win11-essentials">DISA Windows 11 STIG (CAT I &amp; II)</option>
        <option value="recon-privacy-v1">ReconSpace Privacy &amp; Telemetry v1</option>
      </select>

      <div class="benchmark-mode-toggle" role="group" aria-label="Evidence interpretation mode">
        <button type="button" id="benchmarkModeEffective" class="benchmark-mode-btn active" title="Demonstrated effective system behavior (including verified OS defaults)">Effective Protection</button>
        <button type="button" id="benchmarkModeConformance" class="benchmark-mode-btn" title="Strict benchmark policy conformance (requires explicit policy where mandated)">Benchmark Conformance</button>
      </div>

      <label class="benchmark-checkbox-label" title="Request elevation to audit BitLocker, TPM, and Advanced Audit policies">
        <input type="checkbox" id="benchmarkElevatedCheck">
        <span>Include administrator checks</span>
      </label>
    </div>

    <div class="benchmark-toolbar-group">
      <button type="button" id="benchmarkRunBtn" class="primary" style="padding:8px 18px;font-weight:700">Run benchmark</button>

      <select id="benchmarkExportSelect" class="benchmark-select" onchange="if(this.value){window.BenchmarkUI.exportReport(this.value);this.value='';}">
        <option value="">Export Report...</option>
        <option value="json">Export Evidence JSON</option>
        <option value="csv">Export Findings CSV</option>
        <option value="html">Export Print HTML Report</option>
      </select>
    </div>
  </div>

  <div id="benchmarkHero" class="benchmark-hero hidden">
    <div class="benchmark-gauge-box" style="position:relative">
      <svg class="benchmark-donut-svg" viewBox="0 0 140 140">
        <circle class="benchmark-donut-bg" cx="70" cy="70" r="54"></circle>
        <circle id="benchmarkDonutFill" class="benchmark-donut-fill" cx="70" cy="70" r="54" stroke-dasharray="0 339.29"></circle>
      </svg>
      <div class="benchmark-gauge-content">
        <span id="benchmarkGaugePct" class="benchmark-gauge-pct">--%</span>
        <span id="benchmarkGaugeGrade" class="benchmark-gauge-grade grade-b">Grade --</span>
      </div>
    </div>

    <div class="benchmark-hero-stats">
      <div>
        <h3 style="margin:0 0 4px 0;font-size:18px">Security Posture Assessment</h3>
        <p style="margin:0;font-size:13px;color:var(--text-dim)">Local read-only evaluation. Checks requiring administrator elevation do not penalize your compliance score.</p>
      </div>

      <div class="benchmark-coverage-bar-wrap">
        <div class="benchmark-coverage-label-bar">
          <span>Evaluation Evidence Coverage</span>
          <span id="benchmarkCovText">--% Evaluated</span>
        </div>
        <div class="benchmark-progress-track">
          <div id="benchmarkCovFill" class="benchmark-progress-fill" style="width:0%"></div>
        </div>
      </div>

      <div id="benchmarkStatChips" class="benchmark-stat-chips"></div>
      <div id="benchmarkGapAlert" class="benchmark-gap-alert hidden"></div>
    </div>
  </div>

  <div id="benchmarkCategoriesGrid" class="benchmark-categories-grid"></div>

  <div class="benchmark-filters-bar">
    <div class="benchmark-pill-group">
      <button type="button" class="benchmark-pill active" data-filter="all" onclick="window.BenchmarkUI.setFilter('all')">All</button>
      <button type="button" class="benchmark-pill" data-filter="fail" onclick="window.BenchmarkUI.setFilter('fail')">Failed</button>
      <button type="button" class="benchmark-pill" data-filter="elev" onclick="window.BenchmarkUI.setFilter('elev')">Elevate Needed</button>
      <button type="button" class="benchmark-pill" data-filter="pass" onclick="window.BenchmarkUI.setFilter('pass')">Passed</button>
      <button type="button" class="benchmark-pill" data-filter="unresolved" onclick="window.BenchmarkUI.setFilter('unresolved')">Unresolved</button>
    </div>

    <div style="display:flex;align-items:center;gap:10px">
      <select id="benchmarkSeverityFilter" class="benchmark-select" style="padding:6px 10px">
        <option value="all">All Severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
      </select>
      <input type="text" id="benchmarkSearchInput" class="benchmark-search-input" placeholder="Search benchmark checks...">
      <span id="benchmarkFilteredCount" style="font-size:12px;color:var(--text-dim)"></span>
    </div>
  </div>

  <div class="benchmark-table-wrap">
    <table class="benchmark-table">
      <thead>
        <tr>
          <th style="width:110px">Status</th>
          <th>Requirement / Title</th>
          <th style="width:80px">Severity</th>
          <th>Observed</th>
          <th>Expected</th>
          <th style="width:100px">Remediation</th>
        </tr>
      </thead>
      <tbody id="benchmarkFindingsTbody">
        <tr>
          <td colspan="6" style="text-align:center;padding:32px;color:var(--text-dim)">
            No benchmark audit has been executed yet. Select a profile above and click <strong>Run benchmark</strong>.
          </td>
        </tr>
      </tbody>
    </table>
  </div>

  <!-- Remediation Drawer -->
  <div id="benchmarkDrawerBackdrop" class="benchmark-drawer-backdrop" onclick="window.BenchmarkUI.closeDrawer()"></div>
  <div id="benchmarkDrawer" class="benchmark-drawer">
    <div id="benchmarkDrawerContent"></div>
  </div>
</div>`;
}

function getPreScanHub(name){
  if(name==='ai'){
    let savedKey = localStorage.getItem('rs_ai_key') || '';
    let savedProvider = localStorage.getItem('rs_ai_provider') || 'heuristic';
    let savedModel = localStorage.getItem('rs_ai_model') || '';
    let savedEndpoint = localStorage.getItem('rs_ai_endpoint') || '';
    let savedCliCmd = localStorage.getItem('rs_ai_cli_cmd') || '';
    let savedCliArgs = localStorage.getItem('rs_ai_cli_args') || '';
    const isCliPre = ['antigravity','ags','codex','gemini_cli','claude_cli','custom_cli'].includes(savedProvider);

    return `<div style="margin-top:20px" class="zoom-stage">
      <div class="hub-hero">
        <div class="hub-orb" style="background:linear-gradient(135deg,#764a57,#ae838f)">✦</div>
        <div>
          <h2>AI Audit Advisor</h2>
          <p>Triage Windows telemetry with an intelligent AI systems analyst. Supports local CLI agents (Antigravity/AGS, Codex, Gemini CLI) with zero extra API keys, OpenAI-compatible endpoints, Anthropic Claude, Google Gemini, Ollama (local LLM), and built-in offline heuristics.</p>
        </div>
      </div>

      <!-- Configuration Card (available before and after scan) -->
      <div class="panel" style="margin-top:20px;padding:20px">
        <h3 style="margin-top:0;font-size:16px;font-weight:750">AI Advisor Configuration &amp; Setup</h3>
        <p class="small" style="margin-bottom:12px">Configure your AI engine below. Use local CLI agents (Antigravity/AGS, Codex CLI) to run without an extra API key, or connect cloud APIs.</p>
        <div id="aiDetectedClisPre" style="margin-bottom:14px;display:flex;gap:6px;flex-wrap:wrap">${renderDetectedCLIsHtml()}</div>
        <div class="grid" style="grid-template-columns:repeat(auto-fit, minmax(220px, 1fr));gap:14px;margin-top:14px">
          <div>
            <label style="display:block;font-size:12px;font-weight:600;margin-bottom:4px">AI Engine / Provider</label>
            <select id="aiProviderSelectPre" style="width:100%;padding:7px;border-radius:6px;background:var(--card);color:var(--fg);border:1px solid var(--border)" onchange="onAIProviderChange(this.value);localStorage.setItem('rs_ai_provider',this.value)">
              <option value="heuristic" ${savedProvider==='heuristic'?'selected':''}>Offline Heuristic Engine (No Key Required)</option>
              <optgroup label="Local CLI Agents (Zero Extra API Key)">
                <option value="antigravity" ${savedProvider==='antigravity'||savedProvider==='ags'?'selected':''}>✦ Antigravity / AGS CLI (Local Session)</option>
                <option value="codex" ${savedProvider==='codex'?'selected':''}>✦ OpenAI Codex CLI (Local Session)</option>
                <option value="gemini_cli" ${savedProvider==='gemini_cli'?'selected':''}>✦ Google Gemini CLI (Local Session)</option>
                <option value="claude_cli" ${savedProvider==='claude_cli'?'selected':''}>✦ Anthropic Claude CLI (Local Session)</option>
                <option value="custom_cli" ${savedProvider==='custom_cli'?'selected':''}>✦ Custom Agent CLI (Local Executable)</option>
              </optgroup>
              <optgroup label="Cloud API Providers (API Key Required)">
                <option value="openai" ${savedProvider==='openai'?'selected':''}>OpenAI / OpenRouter / Groq</option>
                <option value="anthropic" ${savedProvider==='anthropic'?'selected':''}>Anthropic Claude</option>
                <option value="gemini" ${savedProvider==='gemini'?'selected':''}>Google Gemini</option>
                <option value="ollama" ${savedProvider==='ollama'?'selected':''}>Ollama (Local LLM)</option>
              </optgroup>
            </select>
          </div>
          <div id="aiKeyBoxPre" style="${savedProvider==='heuristic'||savedProvider==='ollama'||isCliPre?'display:none':''}">
            <label style="display:block;font-size:12px;font-weight:600;margin-bottom:4px">API Key (Saved locally)</label>
            <input type="password" id="aiApiKeyInputPre" value="${esc(savedKey)}" placeholder="sk-..." style="width:100%;padding:7px;border-radius:6px;background:var(--card);color:var(--fg);border:1px solid var(--border)" onchange="localStorage.setItem('rs_ai_key', this.value.trim())">
          </div>
          <div id="aiCliBoxPre" style="${isCliPre?'':'display:none'}">
            <label style="display:block;font-size:12px;font-weight:600;margin-bottom:4px">CLI Executable / Path (Auto-detected if empty)</label>
            <input type="text" id="aiCliCommandInputPre" value="${esc(savedCliCmd)}" placeholder="Auto-detected or custom path" style="width:100%;padding:7px;border-radius:6px;background:var(--card);color:var(--fg);border:1px solid var(--border)" onchange="localStorage.setItem('rs_ai_cli_cmd', this.value.trim())">
          </div>
          <div id="aiCliArgsBoxPre" style="${isCliPre?'':'display:none'}">
            <label style="display:block;font-size:12px;font-weight:600;margin-bottom:4px">CLI Extra Arguments (Optional)</label>
            <input type="text" id="aiCliArgsInputPre" value="${esc(savedCliArgs)}" placeholder="e.g. --profile fast" style="width:100%;padding:7px;border-radius:6px;background:var(--card);color:var(--fg);border:1px solid var(--border)" onchange="localStorage.setItem('rs_ai_cli_args', this.value.trim())">
          </div>
          <div id="aiModelBoxPre">
            <label style="display:block;font-size:12px;font-weight:600;margin-bottom:4px">Model Override (Optional)</label>
            <input type="text" id="aiModelInputPre" value="${esc(savedModel)}" placeholder="Default for provider" style="width:100%;padding:7px;border-radius:6px;background:var(--card);color:var(--fg);border:1px solid var(--border)" onchange="localStorage.setItem('rs_ai_model', this.value.trim())">
          </div>
          <div id="aiEndpointBoxPre" style="${savedProvider==='heuristic'||isCliPre?'display:none':''}">
            <label style="display:block;font-size:12px;font-weight:600;margin-bottom:4px">Custom Endpoint (Optional)</label>
            <input type="text" id="aiEndpointInputPre" value="${esc(savedEndpoint)}" placeholder="Default provider API URL" style="width:100%;padding:7px;border-radius:6px;background:var(--card);color:var(--fg);border:1px solid var(--border)" onchange="localStorage.setItem('rs_ai_endpoint', this.value.trim())">
          </div>
        </div>

        <div id="aiCliBannerPre" style="${isCliPre?'':'display:none'};margin-top:12px;padding:10px 14px;border-radius:8px;background:rgba(118,74,87,0.15);border:1px solid #764a57;font-size:12px;color:var(--fg)">
          <b>⚡ Zero-API-Key Local Agent Mode:</b> Runs directly through your local CLI agent without requiring an external paid API key or token.
        </div>

        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;margin-top:16px;padding-top:14px;border-top:1px solid var(--border)">
          <label style="display:flex;align-items:center;gap:8px;font-size:12px;cursor:pointer">
            <input type="checkbox" id="aiRedactTogglePre" checked>
            <span><b>Privacy Guard:</b> Sanitize usernames, hostnames, paths, and secrets before prompting</span>
          </label>
          <div style="display:flex;gap:10px;flex-wrap:wrap">
            <button type="button" class="secondary" onclick="copySanitizedPrompt(this)">Preview Prompt Format</button>
            <label class="button secondary" style="cursor:pointer;margin:0;padding:6px 12px;border-radius:8px;font-size:13px;display:inline-flex;align-items:center">
              Load Saved Report (.json)
              <input type="file" accept=".json,application/json" style="display:none" onchange="handleReportImport(event)">
            </label>
            <button type="button" class="primary" onclick="startAuditWithAI()">
              Start a full audit with AI review
            </button>
          </div>
        </div>
      </div>

      <div class="hub-card-grid" style="margin-top:16px">
        <div class="hub-card">
          <div class="hub-card-head"><div class="hub-card-title"><svg viewBox="0 0 24 24" width="20" height="20" style="margin-right:6px"><use href="#cmm-ico-protection"/></svg> Privacy-First Redaction</div></div>
          <div class="hub-card-desc">Usernames, hostnames, paths, and secret tokens are automatically sanitized before prompting.</div>
        </div>
        <div class="hub-card">
          <div class="hub-card-head"><div class="hub-card-title"><svg viewBox="0 0 24 24" width="20" height="20" style="margin-right:6px"><use href="#cmm-ico-performance"/></svg> Structured Recommendations</div></div>
          <div class="hub-card-desc">Classified into Critical Actions, Quick Wins, Safety Warnings (never touch dev workspaces), and Architecture Explainers.</div>
        </div>
        <div class="hub-card">
          <div class="hub-card-head"><div class="hub-card-title"><svg viewBox="0 0 24 24" width="20" height="20" style="margin-right:6px"><use href="#cmm-ico-clean"/></svg> Copyable PowerShell Recipes</div></div>
          <div class="hub-card-desc">Every action includes standard Microsoft PowerShell commands ready for 1-click clipboard copy.</div>
        </div>
      </div>
    </div>`;
  }
  return '';
}

let scanRunning=false, scanSubmitting=false, pageTransition=null, navigationSequence=0;
let uiZoom=1;
function setZoom(delta){
  uiZoom=delta===0?1:Math.max(.85,Math.min(1.15,uiZoom+delta));
  document.body.dataset.zoom=String(uiZoom);
  document.body.style.setProperty('--ui-zoom',String(uiZoom));
  $('#zoomReadout').textContent=Math.round(uiZoom*100)+'%';
}
// Pages that belong to My Tools, and the order of the side bar.
const TOOLS={manage:['Apps & Startup','Uninstall apps and choose what starts with Windows','#f58a1c'],optimizer:['Optimizer','Windows tweaks you can undo','#33b04c'],benchmark:['Benchmark','Compare your security settings with known baselines','#f2404e'],home:['Full audit','A read-only look at everything on a drive','#e23a8b'],reports:['Reports','Findings, comparisons and exports from your audits','#16b7a0'],ai:['AI Advisor','A second opinion on your audit','#d9992e']};
const RAIL_ORDER=['care','cleanup','protection','performance','applications','clutter','tools','activity','settings'];
const railPage=name=>TOOLS[name]||name==='quick'?'tools':name;
// After a full audit a section can show that audit instead; the side bar always opens the section itself.
let careView=true;
function navigatePage(name,updateHistory=true,care=false){
  const sequence=++navigationSequence;
  if(pageTransition)pageTransition.skipTransition();
  CareMotion.cancel();
  const from=RAIL_ORDER.indexOf(railPage(currentPage)),to=RAIL_ORDER.indexOf(railPage(name));
  const kind=to>from?'down':to<from?'up':TOOLS[currentPage]&&!TOOLS[name]?'back':'zoom';
  document.body.dataset.motionDirection=kind==='back'||kind==='up'?'back':'forward';
  const update=()=>{if(sequence!==navigationSequence)return;applyPage(name,updateHistory,care);CareMotion.marker();};
  // A loaded audit makes the page heavy, so it uses the lighter fade.
  if(REPORT&&!CareMotion.reduced()){
    pageTransition=CareMotion.stage(update,document.body.dataset.motionDirection);
    pageTransition.finished.then(()=>{if(sequence===navigationSequence&&currentPage===name)CareMotion.reveal();},()=>{});
  }else pageTransition=CareMotion.change(kind,update);
}
function toolsHtml(){
  return `<section class="tools-page"><h2 tabindex="-1">My Tools</h2><p>For when you want to look closer.</p><div class="tools-grid">${Object.entries(TOOLS).map(([page,[title,text,colour]],i)=>`<button type="button" class="tool-card" style="--c:${colour};--i:${i}" onclick="navigatePage('${page}')"><i>${cmmIcon(page,26)}</i><b>${title}</b><small>${text}</small></button>`).join('')}</div></section>`;
}
async function loadActivity(){
  const host=$('#activityList');
  try{
    const found=await rsApi('/api/history');
    $('#activityTotal').textContent=found.freed_bytes?`${bytes(found.freed_bytes)} freed in total.`:found.entries.length?'No space freed yet. That happens when you empty the Recycle Bin.':'Nothing has been cleaned or changed yet.';
    host.hidden=!found.entries.length;
    host.innerHTML=found.entries.map(e=>`<div><b>${esc(e.title)}</b><small>${esc(new Date(e.time*1000).toLocaleString())}</small><span>${e.freed_bytes?`${bytes(e.freed_bytes)} freed`:e.moved_bytes?`${bytes(e.moved_bytes)} moved`:''}</span>${e.can_restore?`<button type="button" class="pill" onclick="confirmPutBack('${esc(e.id)}')" aria-label="Put back: ${esc(e.title)}">Put back…</button>`:''}</div>`).join('');
    const kept=(await rsApi('/api/keep')).items;
    $('#keptButton').hidden=!kept.length;
    $('#keptButton').textContent=`Kept items (${kept.length})`;
  }catch(error){$('#activityTotal').textContent=error.message;}
}
const MAX_LISTED=200;
const listedPaths=(rows,line)=>rows.slice(0,MAX_LISTED).map(line).join('')+(rows.length>MAX_LISTED?`<div class="flow-clean-path"><span>And ${(rows.length-MAX_LISTED).toLocaleString()} more</span></div>`:'');
// Shows what one cleanup moved, and moves it back out of the Recycle Bin.
async function confirmPutBack(id){
  try{
    const {items}=await rsApi('/api/history/receipt?id='+encodeURIComponent(id)),count=`${items.length.toLocaleString()} item${items.length===1?'':'s'}`;
    rsDialog(`<h2>Put back ${count}?</h2><p>They return from the Recycle Bin to where they were. Nothing is overwritten.</p><div class="flow-clean-preview sc-preview">${listedPaths(items,([path,size])=>`<div class="flow-clean-path"><span>${bytes(size)}</span><code>${esc(path)}</code></div>`)}</div><div class="flow-dialog-actions"><button type="button" class="secondary" onclick="rsCloseDialog()">Cancel</button><button type="button" class="primary" id="putBackButton">Put back</button></div>`);
    $('#putBackButton').onclick=()=>putBack(id);
  }catch(error){rsMessage('Could not open this cleanup',error.message);}
}
async function putBack(id){
  const go=$('#putBackButton');go.disabled=true;go.textContent='Putting back…';
  try{
    const done=await rsApi('/api/history/restore',{id,confirm:true}),left=done.items.filter(x=>!x.ok);
    rsDialog(`<h2>${left.length?`${done.restored.toLocaleString()} of ${done.total.toLocaleString()} put back`:'Everything is back'}</h2><p>${done.restored?`${bytes(done.restored_bytes)} returned to where it was.`:'Nothing was changed.'}</p>${left.length?`<div class="flow-clean-preview sc-preview">${listedPaths(left,x=>`<div class="flow-clean-path"><span>${esc(x.detail)}</span><code>${esc(x.path)}</code></div>`)}</div>`:''}<div class="flow-dialog-actions"><button type="button" class="primary" onclick="rsCloseDialog()">Done</button></div>`);
  }catch(error){rsMessage('Could not put these back',error.message);}
  if($('#activityList'))loadActivity();
}
// Everything the person chose to keep. Removing a line only means it can be suggested again.
async function showKept(){
  try{
    const kept=(await rsApi('/api/keep')).items;
    if($('#activityList'))loadActivity();
    if(!kept.length){rsCloseDialog();return;}
    rsDialog(`<h2>Kept items</h2><p>These are never suggested or cleaned. Remove one to have it suggested again.</p><div class="flow-clean-preview sc-preview kept-list">${kept.map(k=>`<div><code>${esc(k.path)}</code><button type="button" class="pill" onclick="releaseKept('${esc(k.id)}')" aria-label="Remove ${esc(k.path)} from this list">Remove</button></div>`).join('')}</div><div class="flow-dialog-actions"><button type="button" class="primary" onclick="rsCloseDialog()">Done</button></div>`);
  }catch(error){rsMessage('Could not read your kept items',error.message);}
}
async function releaseKept(id){
  try{await rsApi('/api/keep/release',{id});}catch(error){rsMessage('Could not remove it',error.message);return;}
  showKept();
}
// What each section offers before anything is scanned: headline, text, then icon, title and detail.
const LANDINGS={
 cleanup:['Cleanup','Clear out temporary files, caches and old logs.',[['clean','System junk','Temporary files, crash reports and logs'],['applications','Browser and app caches','Sign-ins, bookmarks and history stay'],['activity','Easy to undo','Put any cleanup back from My Activity']]],
 protection:['Protection','See what guards this PC, and who can see or hear you.',[['protection','Microsoft Defender','Status, quick scan and definitions'],['settings','App permissions','Camera, microphone and location'],['clean','Browsing traces','History, cookies and recent files']]],
 performance:['Performance','Give your PC some breathing room.',[['manage','Startup apps','Choose what opens when you sign in'],['performance','Quick fixes','Memory, DNS, Explorer and search'],['opt','Windows tweaks','Trim background features']]],
 applications:['Applications','Keep the apps you use current, and remove the rest.',[['applications','App updates','Checked with Windows Package Manager'],['clean','Uninstaller','Including the folders apps leave behind'],['manage','Startup','Switch apps off without removing them']]],
 clutter:['My Clutter','Find the files you forgot about.',[['clutter','Large and old files','Over 100 MB, or untouched for a year'],['reports','Old downloads and leftovers','Installers, removed apps and broken shortcuts'],['applications','Duplicates','Exact copies, with one always kept']]],
};
function landingHtml(art,title,text,points,foot){
  return `<section class="landing"><div class="landing-main"><div class="landing-art" data-parallax aria-hidden="true"><div class="parallax-object">${careArtwork(art)}</div></div><div class="landing-copy"><h2 tabindex="-1">${title}</h2><p>${text}</p><ul class="landing-points">${points.map(([i,b,s])=>`<li><i>${cmmIcon(i,20)}</i><span><b>${b}</b><small>${s}</small></span></li>`).join('')}</ul></div></div><div class="landing-foot">${foot}</div></section>`;
}
// Reports has nothing to show before the first full audit.
function moduleWelcome(){
  return landingHtml('smart','Reports','Nothing here yet. Run a full audit, or open one you saved.',[['home','Findings','What takes up space, and why it is there'],['reports','Comparisons','See what changed between two audits'],['activity','Exports','Keep a copy, or share it']],`<label class="pill import-button">Open a saved report<input aria-label="Import report JSON" type="file" accept=".json,application/json" onchange="handleReportImport(event)"></label><button type="button" class="pill main" onclick="navigatePage('home')">Start a full audit</button>`);
}
function renderCareResults(){
  if(!REPORT)return;
  const rs=REPORT.reclaim_summary||{}, h=REPORT.audit_health||{};
  const collectedCount=(rows,suffix)=>rows.length?rows.length+' '+suffix:'No records';
  const cards=[['cleanup','clean','Storage',bytes(rs.path_candidates_nonoverlap_bytes||0),'Path candidates · review required'],['protection','protection','Protection',collectedCount(REPORT.binary_trust||[],'records'),'Signature inventory · check audit coverage'],['performance','performance','Performance',collectedCount(REPORT.processes||[],'processes'),'Process inventory · may be limited by profile'],['applications','applications','Applications',(REPORT.applications||[]).length+' apps','Installed application inventory'],['clutter','clutter','My Clutter',(REPORT.duplicates||[]).length+' groups','Duplicate potential · separate estimate']];
  $('#careResults').innerHTML=`<div class="results-heading"><span class="smart-eyebrow">Your audit is ready</span><h2>A clearer picture of your PC.</h2><p>Explore your findings. You decide what happens next.</p></div><div class="results-grid">${cards.map(([page,icon,title,value,note])=>`<button class="result-card" data-parallax onclick="CareFlow.openModule('${page}',true)"><span class="result-art">${careArtwork(page)}</span><span class="result-title">${title}</span><b>${esc(value)}</b><small>${note}</small><span class="result-review">Review →</span></button>`).join('')}</div><div class="evidence-footer"><span>Evidence coverage: ${h.coverage_score===undefined?'not recorded':esc(h.coverage_score)+'/100'} · evidence quality, not PC health</span><button class="secondary" onclick="navigatePage('reports')">View audit evidence →</button></div><div class="results-footer"><span class="small">Read-only audit · no changes made</span><button onclick="CareFlow.setup('home')">Start another audit</button></div>`;
}
function applyPage(name,updateHistory=true,care=false){
  if(!PAGES[name])name='home';
  careView=name==='care'||!!LANDINGS[name]&&(!REPORT||care||careView&&name===currentPage);
  currentPage=name;
  const page=PAGES[name],views=careView?[]:page.views;
  document.body.dataset.rail=railPage(name)!==name||REPORT&&page.views.length?'mini':'wide';
  document.body.dataset.page=name;
  $('#pageTitle').textContent=page.title;
  $('#toolsBack').classList.toggle('hidden',railPage(name)===name);
  $$('button[data-page]').forEach(el=>{el.classList.toggle('active',el.dataset.page===railPage(name));if(el.classList.contains('rail-item')){if(el.dataset.page===railPage(name))el.setAttribute('aria-current','page');else el.removeAttribute('aria-current');}});
  $('#scanComposer').classList.toggle('hidden',name==='home'?(scanRunning||!!REPORT):name!=='settings');
  $('#liveMonitor').classList.toggle('hidden',name!=='home'||!scanRunning);
  $('#careResults').classList.toggle('hidden',name!=='home'||!REPORT||scanRunning);
  (name==='home'?$('#welcomeActions'):$('#scanSlot')).appendChild($('#scan'));
  $('#scopeSummary').textContent=$('#root').value+' · '+$('#profile').value+' audit';
  const intro=$('#moduleIntro');
  intro.classList.toggle('hidden',name==='home'||name==='settings');
  intro.innerHTML=careView?SmartCare.html():name==='tools'?toolsHtml():name==='activity'?'<section class="tools-page"><h2 tabindex="-1">My Activity</h2><div class="activity-head"><p id="activityTotal" role="status">Loading…</p><button type="button" class="pill" id="keptButton" onclick="showKept()" hidden></button></div><div id="activityList" class="activity-list" hidden></div></section>':`<section class="module-banner">${TOOLS[name]?'<button type="button" class="care-back" onclick="navigatePage(\'tools\')">‹ My Tools</button>':''}<span class="module-symbol">${careArtwork({benchmark:'protection',optimizer:'performance',quick:'cleanup',manage:'applications'}[name]||name)}</span><div><h2>${page.title}</h2><p>${page.description}</p></div>${['quick','manage','optimizer','benchmark'].includes(name)?'':`<button type="button" class="secondary" onclick="navigatePage('settings')">Configure scan</button>`}</section>${name==='quick'?QuickClean.html():name==='manage'?AppsStartup.html():name==='benchmark'?getBenchmarkDashboardHtml():(name==='optimizer'?getOptimizerDashboardHtml():(!REPORT?(name==='ai'?getPreScanHub(name):moduleWelcome(name)):''))}`;
  $('#summary').classList.toggle('hidden',!REPORT||name==='settings'||name==='home'||name==='benchmark'||name==='optimizer'||name==='quick'||name==='manage'||name==='tools'||name==='activity'||careView);
  $$('.tab').forEach(el=>el.classList.toggle('hidden',!views.includes(el.dataset.view)));
  const guided=CareFlow.enterPage(careView?'care':name);
  if(REPORT&&views.length&&name!=='home'&&!guided)switchTab(page.views[0],false);
  if(name==='settings')$('.advanced').open=true;
  else if(name==='home')$('.advanced').open=false;
  if(careView) SmartCare.init();
  if(name==='activity') loadActivity();
  if(name==='quick') QuickClean.init();
  if(name==='manage') AppsStartup.init();
  if(name==='benchmark') setTimeout(() => { if (window.BenchmarkUI) window.BenchmarkUI.init(); }, 30);
  if(name==='optimizer') setTimeout(() => { if (window.OptimizerUI) window.OptimizerUI.init(); }, 30);
  if(updateHistory&&location.hash!=='#'+name)history.pushState(null,'','#'+name);

  window.scrollTo({top:0,behavior:'instant'});
}

const MAX_IMPORTED_REPORT_BYTES=64*1024*1024,MAX_IMPORTED_SECTION_ROWS=100000;
const $=s=>document.querySelector(s), $$=s=>document.querySelectorAll(s);

let scanStartTime=null, timerInterval=null, lastKnownPhase='', activityEventsCount=0;

function setRoot(p){
  let el=$('#root');
  if(el){ el.value=p; el.focus(); }
}

function updateTimer(){
  if(!scanStartTime)return;
  let elapsedSec=Math.floor((Date.now()-scanStartTime)/1000);
  let mins=String(Math.floor(elapsedSec/60)).padStart(2,'0');
  let secs=String(elapsedSec%60).padStart(2,'0');
  let el=$('#elapsedTimer');
  if(el)el.textContent=`${mins}:${secs}`;
}

function logActivity(message, kind='item'){
  let elapsedSec=scanStartTime?Math.floor((Date.now()-scanStartTime)/1000):0;
  let mins=String(Math.floor(elapsedSec/60)).padStart(2,'0');
  let secs=String(elapsedSec%60).padStart(2,'0');
  let timeStr=`[${mins}:${secs}]`;
  let feed=$('#activityFeed');
  if(!feed)return;
  activityEventsCount++;
  $('#activityCount').textContent=`${activityEventsCount} events logged`;
  let row=document.createElement('div');
  row.className=`activity-row ${kind}`;
  row.innerHTML=`<span class="t">${timeStr}</span><span class="m">${esc(message)}</span>`;
  feed.appendChild(row);
  if(feed.childNodes.length>80)feed.removeChild(feed.firstChild);
  feed.scrollTop=feed.scrollHeight;
}

function getStageIndex(phase){
  if(!phase||phase==='idle'||phase==='queued')return -1;
  if(phase==='filesystem'||phase==='filesystem_done')return 0;
  if(phase==='duplicates'||phase==='duplicate_hashing'||phase==='project_context')return 1;
  if(phase==='applications'||phase==='startup')return 2;
  if(phase==='windows_deep_inventory')return 3;
  if(phase==='process_context'||phase==='execution_metadata')return 4;
  if(phase==='binary_trust'||phase==='ownership_permissions')return 5;
  if(phase==='rule_intelligence'||phase==='classification'||phase==='ownership_graph')return 6;
  if(phase==='done')return 7;
  return 0;
}

function updatePipelineStepper(stageIdx, isRunning){
  for(let i=0;i<7;i++){
    let node=$('#step-'+i);
    if(!node)continue;
    let badge=node.querySelector('.step-badge');
    node.classList.remove('pending','active','completed');
    if(stageIdx===-1){
      node.classList.add('pending');
      if(badge)badge.textContent='Pending';
    }else if(i<stageIdx||stageIdx===7){
      node.classList.add('completed');
      if(badge)badge.textContent='Done';
    }else if(i===stageIdx){
      if(isRunning){
        node.classList.add('active');
        if(badge)badge.textContent='Active';
      }else{
        node.classList.add('completed');
        if(badge)badge.textContent='Done';
      }
    }else{
      node.classList.add('pending');
      if(badge)badge.textContent='Pending';
    }
  }
}

function calculateProgressPct(phase, p){
  if(phase==='done')return 100;
  if(!phase||phase==='idle')return 0;
  if(phase==='queued')return 2;
  if(phase==='filesystem'){
    let files=p.files_seen||0;
    return Math.min(25, 3+Math.round((files/40000)*22));
  }
  if(phase==='filesystem_done')return 25;
  if(phase==='duplicates'||phase==='duplicate_hashing'){
    let sub=(p.total&&p.total>0)?Math.round(((p.done||0)/p.total)*12):5;
    return 25+sub;
  }
  if(phase==='project_context')return 38;
  if(phase==='applications')return 42;
  if(phase==='startup')return 48;
  if(phase==='windows_deep_inventory'){
    let sub=(p.total&&p.total>0)?Math.round(((p.done||0)/p.total)*20):10;
    return 50+sub;
  }
  if(phase==='process_context')return 72;
  if(phase==='execution_metadata')return 78;
  if(phase==='rule_intelligence')return 80;
  if(phase==='classification')return 83;
  if(phase==='binary_trust'){
    let sub=(p.total_batches&&p.total_batches>0)?Math.round(((p.batch||1)/p.total_batches)*6):3;
    return 84+sub;
  }
  if(phase==='ownership_permissions'){
    let sub=(p.total_batches&&p.total_batches>0)?Math.round(((p.batch||1)/p.total_batches)*4):2;
    return 90+sub;
  }
  if(phase==='ownership_graph')return 95;
  return 50;
}

function showError(message,kind='application'){
  let box=$('#error');
  box.textContent=String(message||'Unknown error');
  box.dataset.kind=kind;
  box.classList.remove('hidden');
}
function clearError(kind=''){
  let box=$('#error');
  if(kind&&box.dataset.kind!==kind)return;
  box.textContent='';
  delete box.dataset.kind;
  box.classList.add('hidden');
}

function bytes(n){
  if(n===null||n===undefined)return 'Unknown';
  let sign=Number(n)<0?'-':'',v=Math.abs(Number(n)),u=['B','KB','MB','GB','TB','PB'],i=0;
  while(v>=1024&&i<u.length-1){v/=1024;i++}
  return sign+(i?v.toFixed(v>=100?0:v>=10?1:2):Math.round(v))+' '+u[i];
}
function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function cls(d){return d==='probably_safe_cleanup'?'safe':d==='manual_review'?'review':d==='intentional_tooling'?'tooling':d==='do_not_touch'?'dont':'info'}
function label(d){
  return ({
    probably_safe_cleanup: 'Probably Safe',
    manual_review: 'Manual Review',
    intentional_tooling: 'Developer Tool',
    do_not_touch: 'Protected / Keep',
    informational: 'Informational'
  })[d] || d;
}
function age(d){if(d===null||d===undefined)return 'unknown';return d<1?'<1 day':d<30?Math.round(d)+' days':d<365?(d/30).toFixed(1)+' months':(d/365).toFixed(1)+' years'}

const CATEGORY_META = {
  system_temp: { title: "System & Temporary Files", icon: cmmIcon('clean', 20), desc: "Transient OS caches, crash dumps, and temp files. Review the owning workflow before any cleanup." },
  dev_build: { title: "Development & Build Caches", icon: cmmIcon('performance', 20), desc: "Dependencies, intermediate compilers, virtualenvs, and package manager caches." },
  ai_ml: { title: "AI & Machine Learning Models", icon: cmmIcon('ai', 20), desc: "Large weights, transformer models, and checkpoints (Ollama, HuggingFace, PyTorch, ComfyUI)." },
  browser_app: { title: "Browsers & Application Data", icon: cmmIcon('clean', 20), desc: "Browser cache storage, WebKit/Chromium storage, and communication app media buffers." },
  apps_installers: { title: "Applications & Installers", icon: cmmIcon('applications', 20), desc: "Installed software and setup packages. Use Windows or vendor-supported management; never delete program files manually." },
  virtualization: { title: "Virtual Machines & Containers", icon: cmmIcon('clutter', 20), desc: "Virtual hard disks (VHDX), container layers, Docker images, and hypervisor disks." },
  diagnostics: { title: "Diagnostics & Storage Candidates", icon: cmmIcon('reports', 20), desc: "Memory dumps, trace logs, database files, and large files requiring review." },
  app_leftovers: { title: "Application Leftovers", icon: cmmIcon('applications', 20), desc: "Residual AppData and ProgramData folders from uninstalled applications." },
  privacy_permissions: { title: "Privacy & Permissions", icon: cmmIcon('protection', 20), desc: "Hardware consent permissions, Defender status, and security findings." },
  system_maintenance: { title: "System Maintenance", icon: cmmIcon('performance', 20), desc: "System memory pressure, performance optimization, and routine maintenance candidates." },
  other: { title: "Other Storage Findings", icon: cmmIcon('smart', 20), desc: "Miscellaneous storage items and files requiring assessment." }
};

const CATEGORY_MAP = {
  temp: 'system_temp', cache: 'system_temp', crash_dumps: 'system_temp', windows_delivery_optimization: 'system_temp', windows_error_reporting: 'system_temp', repro: 'system_temp', logs: 'system_temp', recycle_bin: 'system_temp', installer_package_cache: 'system_temp', windows_upgrade_residue: 'system_temp', prefetch: 'system_temp',
  pip_cache: 'dev_build', npm_cache: 'dev_build', yarn_cache: 'dev_build', pnpm_cache: 'dev_build', cargo_cache: 'dev_build', gradle_cache: 'dev_build', nuget_cache: 'dev_build', node_modules: 'dev_build', rust_target: 'dev_build', python_venv: 'dev_build', build_output: 'dev_build',
  huggingface_cache: 'ai_ml', torch_cache: 'ai_ml', ollama_models: 'ai_ml', comfyui_models: 'ai_ml', ai_model_cache: 'ai_ml',
  browser_cache: 'browser_app', electron_cache: 'browser_app', spotify_cache: 'browser_app', discord_cache: 'browser_app', slack_cache: 'browser_app', teams_cache: 'browser_app',
  downloads: 'apps_installers', steam_games: 'apps_installers', epic_games: 'apps_installers', store_apps: 'apps_installers', isolated_installs: 'apps_installers',
  wsl_disks: 'virtualization', docker_data: 'virtualization', vm_disks: 'virtualization',
  orphaned_app_data: 'app_leftovers', application_leftover: 'app_leftovers', privacy_consent_store: 'privacy_permissions', defender_status: 'privacy_permissions', system_memory_status: 'system_maintenance',
  memory_dump: 'diagnostics', large_file: 'diagnostics', archive: 'diagnostics'
};

let selectedCategory = 'all';

function getCollector(name){
  return (REPORT&&REPORT.collectors||[]).find(c=>c.name===name);
}

function getCategoryGroup(f) {
  if (f && f.category_group && CATEGORY_META[f.category_group]) return f.category_group;
  let cat = String(f?.category || '').toLowerCase();
  return CATEGORY_MAP[cat] || 'other';
}

function selectCat(catId) {
  selectedCategory = catId;
  render();
}

function switchTab(viewName,animateView=true) {
  if(REPORT&&!PAGES[currentPage].views.includes(viewName)){
    const owner=Object.keys(PAGES).find(name=>name!=='home'&&PAGES[name].views.includes(viewName));
    if(owner)applyPage(owner,true);
  }
  let activeTab=null;
  $$('.tab').forEach(x => {
    let active = x.dataset.view === viewName;
    x.classList.toggle('active', active);
    x.setAttribute('aria-selected', active ? 'true' : 'false');
    x.setAttribute('tabindex', active ? '0' : '-1');
    if(active)activeTab=x;
  });
  if(activeTab)$('#view').setAttribute('aria-labelledby',activeTab.id);
  currentView = viewName;
  CareFlow.raw();
  render();
  if(animateView)CareMotion.animate($('#view'),[{opacity:.45,transform:'translateY(5px)'},{opacity:1,transform:'none'}],{duration:240,easing:'ease-out'});
}

function switchCategory(catId) {
  selectedCategory = catId;
  switchTab('findings');
}

function copyPath(btn, path) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(path).then(() => {
      let old = btn.textContent;
      btn.textContent = '✓ Copied';
      btn.style.color = 'var(--good)';
      setTimeout(() => { btn.textContent = old; btn.style.color = ''; }, 1600);
    }).catch(() => {});
  }
}

function simpleTable(rows,cols){
  if(!rows||!rows.length)return '<div class="notice">No records were returned for this section.</div>';
  let h='<div class="tablewrap"><table><thead><tr>'+cols.map(c=>`<th scope="col">${esc(c[0])}</th>`).join('')+'</tr></thead><tbody>';
  for(let row of rows){
    h+='<tr>'+cols.map(c=>`<td class="${c[2]||''}">${c[1](row)}</td>`).join('')+'</tr>';
  }
  return h+'</tbody></table></div>';
}

function barChart(title,rows){
  let max=Math.max(1,...rows.map(x=>Number(x.value)||0));
  return `<div class="chart"><h3>${esc(title)}</h3>`+rows.map(x=>`<div class="barrow"><div class="barlabel" title="${esc(x.label)}">${esc(x.label)}</div><div class="bar"><i style="width:${Math.max(1,(Number(x.value)||0)/max*100)}%"></i></div><div class="barval">${bytes(x.value)}</div></div>`).join('')+'</div>';
}

function profileHint(){
  let p=$('#profile').value,d=PROFILE_DEFAULTS[p];
  $('#profileHint').textContent=`${p}: ${d.scan_duplicates?'duplicates '+d.duplicate_min_mb+' MB–'+bytes(d.duplicate_max_mb*1024*1024):'duplicate hashing off'} · top ${d.top_files} files · ${d.deep_windows_inventory?'deep Windows inventory':'basic Windows inventory'}`;
}

function renderMetrics(){
  let r=REPORT,s=r.stats,rs=r.reclaim_summary||{},ah=r.audit_health||{};
  let total=s.filesystem_total_bytes||0,used=s.filesystem_used_bytes||0;
  $('#metrics').innerHTML=`
    <div class="metric"><span>Filesystem used</span><b>${bytes(used)}</b><span>${total?Math.round(used/total*100)+'% of '+bytes(total):'volume total unavailable'}</span></div>
    <div class="metric"><span>Free space</span><b>${bytes(s.filesystem_free_bytes)}</b><span>at scan start</span></div>
    <div class="metric good"><span>Conservative path candidates</span><b>${bytes(rs.path_candidates_nonoverlap_bytes||0)}</b><span>overlap-suppressed; requires review</span></div>
    <div class="metric warn"><span>Duplicate potential</span><b>${bytes(rs.duplicate_potential_bytes_separate||0)}</b><span>separate / non-additive</span></div>
    <div class="metric info"><span>Traversed</span><b>${bytes(s.bytes_seen)}</b><span>${Number(s.files_seen||0).toLocaleString()} files · ${Number(s.scan_rate_files_per_second||0).toLocaleString(undefined,{maximumFractionDigits:0})}/s</span></div>
    <div class="metric"><span>Audit coverage</span><b>${ah.coverage_score??'n/a'}</b><span>${esc(ah.coverage_grade||'unknown')} · ${ah.collectors_succeeded||0}/${ah.collectors_requested||0} collectors</span></div>
  `;

  // Update tab counts
  $('#count-plan').textContent=Number(rs.actionable_findings_total||0).toLocaleString();
  $('#count-findings').textContent=Number((r.findings||[]).length).toLocaleString();
  $('#count-dirs').textContent=Number((r.top_directories||[]).length).toLocaleString();
  $('#count-files').textContent=Number((r.top_files||[]).length).toLocaleString();
  $('#count-duplicates').textContent=Number((r.duplicates||[]).length).toLocaleString();
  $('#count-tooling').textContent=Number((r.project_artifacts||[]).length).toLocaleString();
  $('#count-apps').textContent=Number((r.applications||[]).length).toLocaleString();
  $('#count-ownership').textContent=Number((r.application_footprints||[]).length).toLocaleString();
  $('#count-processes').textContent=Number((r.processes||[]).length).toLocaleString();
  $('#count-trust').textContent=Number((r.binary_trust||[]).length).toLocaleString();
  $('#count-permissions').textContent=Number((r.path_security||[]).length).toLocaleString();
  $('#count-startup').textContent=Number((r.startup||[]).length).toLocaleString();
  $('#count-services').textContent=Number((r.services||[]).length).toLocaleString();
  $('#count-tasks').textContent=Number((r.scheduled_tasks||[]).length).toLocaleString();
  $('#count-system').textContent=Number((r.collectors||[]).length).toLocaleString();
}

function scopeBanner(){
  let root=REPORT.stats?.root||'the selected root';
  return `<div class="scope-band"><span aria-hidden="true">⌖</span><div><strong>Two scopes, kept separate</strong><p>File sizes, folders, duplicates, and path cleanup candidates are limited to <span class="path">${esc(root)}</span>. Installed apps, processes, startup entries, services, tasks, WSL/Docker, trust, and Windows platform evidence describe the wider host. Their estimates are shown separately and are not added to path cleanup totals.</p></div></div>`;
}

function depthMatrix(){
  let domains=REPORT.audit_health?.depth_domains||[];
  if(!domains.length)return '<div class="notice">This imported report predates the domain-level depth ledger. Collector details remain available under System inventory.</div>';
  let labels={complete:'Complete',partial:'Partial',blocked:'Blocked',not_available:'Not available'};
  let cards=domains.map(d=>{
    let requested=Number(d.checks_requested||0),succeeded=Number(d.checks_succeeded||0),unavailable=Number(d.checks_not_available||0);
    let limitations=(d.limitations||[]).slice(0,4).map(x=>String(x).replaceAll('_',' ')).join(', ');
    return `<div class="depth-card"><div class="depth-card-top"><div><div class="brief-kicker">Evidence domain</div><h4>${esc(d.title)}</h4></div><span class="depth-status ${esc(d.status)}">${esc(labels[d.status]||d.status)}</span></div><p>${esc(d.description)}</p><div class="depth-meta">${succeeded}/${requested} applicable checks succeeded${unavailable?` · ${unavailable} not available`:''}${limitations?`<div class="depth-limit">Limited: ${esc(limitations)}</div>`:''}</div></div>`;
  }).join('');
  return `<div class="depth-heading"><div><div class="brief-kicker">Depth proof</div><h3>What ReconSpace actually inspected</h3></div><button type="button" class="secondary" onclick="switchTab('system')">Open raw collector evidence</button></div><div class="depth-grid">${cards}</div>`;
}

function decisionBrief(){
  let s=REPORT.stats||{},rs=REPORT.reclaim_summary||{},ah=REPORT.audit_health||{},findings=REPORT.findings||[];
  let total=Number(s.filesystem_total_bytes||0),free=Number(s.filesystem_free_bytes||0),freePct=total?free/total*100:null;
  let storageClass=freePct!==null&&freePct<5?'critical':freePct!==null&&freePct<10?'low':'';
  let storageLabel=freePct===null?'Unknown':freePct<5?'Critical':freePct<10?'Low':freePct<15?'Watch':'Healthy';
  let safe=findings.filter(f=>f.disposition==='probably_safe_cleanup'&&Number(f.estimated_reclaimable_bytes||0)>0);
  let review=findings.filter(f=>f.disposition==='manual_review'&&Number(f.estimated_reclaimable_bytes||0)>0);
  let protectedCount=findings.filter(f=>f.disposition==='intentional_tooling'||f.disposition==='do_not_touch').length;
  let nextTitle=safe.length?`Review ${safe.length} lower-risk candidate${safe.length===1?'':'s'} first`:review.length?`Review ${review.length} candidate${review.length===1?'':'s'} manually`:'No direct path cleanup candidate needs action';
  let nextText=safe.length?'Confirm applications are closed, check the explanation and risk, then use the owning tool’s supported cleanup workflow only after approval.':review.length?'Start with the highest reclaim estimate. Confirm ownership, current use, backups, and the supported management workflow.':'Inspect application and platform opportunities separately; they may be system-wide and overlap other estimates.';
  return `<div class="decision-brief"><section class="brief-main"><div class="health-orb ${storageClass}">${freePct===null?'—':freePct.toFixed(freePct<10?1:0)+'%'}</div><div><div class="brief-kicker">Decision brief · ${esc(storageLabel)} free-space state</div><h2>${bytes(free)} free on the scanned volume</h2><p>${bytes(s.bytes_seen||0)} traversed across ${Number(s.files_seen||0).toLocaleString()} files. Coverage: ${esc(ah.coverage_grade||'unknown')} (${ah.coverage_score??'n/a'}/100). Coverage measures evidence quality—not cleanliness or security.</p></div></section><section class="brief-next"><div class="brief-kicker">Recommended next move</div><h3>${esc(nextTitle)}</h3><p>${esc(nextText)}</p><button type="button" onclick="switchTab('plan')">Open guided action plan</button></section></div>${scopeBanner()}<div class="decision-numbers"><div class="decision-number"><span>Probably safe paths</span><b class="safe">${bytes(rs.probably_safe_path_bytes||0)}</b></div><div class="decision-number"><span>Manual-review paths</span><b class="review">${bytes(rs.manual_review_path_bytes||0)}</b></div><div class="decision-number"><span>Protected / tooling</span><b>${protectedCount.toLocaleString()} items</b></div><div class="decision-number"><span>Deep checks</span><b>${ah.collectors_succeeded||0}/${ah.collectors_requested||0}</b></div></div>`;
}

function planItems(rows,emptyText){
  if(!rows.length)return `<div class="plan-empty">${esc(emptyText)}</div>`;
  return `<div class="plan-list">${rows.slice(0,20).map(f=>{
    let t = f.tier || (f.disposition === 'probably_safe_cleanup' ? 1 : (f.disposition === 'manual_review' ? 2 : 3));
    let tBadge = `<span class="badge ${t === 1 ? 'safe' : (t === 2 ? 'review' : 'danger')}" style="font-weight:750;font-size:10px;margin-right:6px">Tier ${t}</span>`;
    return `<article class="plan-item"><div class="plan-item-head"><div><h4>${tBadge}${esc(f.title)}</h4><span class="pill ${cls(f.disposition)}">${label(f.disposition)}</span> <span class="small">Risk ${esc(f.risk||'unknown')} · Confidence ${esc(f.confidence||'unknown')}</span></div><div class="plan-item-size"><b>${bytes(f.estimated_reclaimable_bytes||0)}</b><span class="small">estimated reclaim</span></div></div><div class="plan-item-path">${esc(f.path)}</div><div class="plan-explain"><div style="grid-column:1/-1"><b>What it is / why it exists</b><p>${esc(f.why_it_exists||'No explanation recorded.')}</p></div><div><b>What you can do</b><p>${esc(f.recommendation||'Review before taking action.')}</p></div><div><b>What can go wrong</b><p>${esc(f.removal_risk||'The effect is unknown; preserve it until ownership is confirmed.')}</p></div></div></article>`;
  }).join('')}</div>`;
}

function actionPlan(){
  let findings=[...(REPORT.findings||[])],rs=REPORT.reclaim_summary||{},ah=REPORT.audit_health||{};
  let safe=findings.filter(f=>f.disposition==='probably_safe_cleanup'&&Number(f.estimated_reclaimable_bytes||0)>0).sort((a,b)=>(b.priority_score||0)-(a.priority_score||0));
  let review=findings.filter(f=>f.disposition==='manual_review'&&Number(f.estimated_reclaimable_bytes||0)>0).sort((a,b)=>(b.priority_score||0)-(a.priority_score||0));
  let held=findings.filter(f=>f.disposition==='intentional_tooling'||f.disposition==='do_not_touch');
  return `${scopeBanner()}<div class="plan-intro"><section class="plan-lane"><div class="lane-kicker">Plan-only workflow</div><h2>From evidence to an approved decision</h2><ol class="plan-steps"><li>Confirm scan coverage and limitations. Current evidence quality: <b>${esc(ah.coverage_grade||'unknown')} ${ah.coverage_score??'n/a'}/100</b>.</li><li>Review “Probably Safe” items. This means regenerable or supported cleanup—not automatic permission.</li><li>Review manual items for ownership, current use, backup, retention, and overlap.</li><li>Export the approval plan. ReconSpace executes nothing.</li></ol><button type="button" id="planExportInline" style="margin-top:10px">Export full approval plan</button></section><section class="plan-lane"><div class="lane-kicker">Non-additive estimates</div><h3>Keep totals honest</h3><div class="decision-numbers" style="grid-template-columns:1fr 1fr;margin:12px 0 0"><div class="decision-number"><span>Path candidates</span><b>${bytes(rs.path_candidates_nonoverlap_bytes||0)}</b></div><div class="decision-number"><span>Duplicates</span><b>${bytes(rs.duplicate_potential_bytes_separate||0)}</b></div><div class="decision-number"><span>Applications</span><b>${bytes(rs.application_potential_bytes_separate||0)}</b></div><div class="decision-number"><span>Platforms</span><b>${bytes(rs.platform_potential_bytes_separate||0)}</b></div></div><p class="small">These four figures can overlap. Never add them into one promised recovery number.</p></section></div><section class="plan-lane"><div class="lane-kicker">Stage 1 · lower-risk review</div><h3>Probably safe candidates (${safe.length})</h3><p class="small">Still verify active work, offline needs, and the owning tool’s supported cleanup method.</p>${planItems(safe,'No probably-safe reclaim candidates were identified in this scan.')}</section><section class="plan-lane" style="margin-top:12px"><div class="lane-kicker">Stage 2 · ownership required</div><h3>Manual-review candidates (${review.length})</h3><p class="small">Potentially valuable data, applications, environments, or shared state. No removal until ownership is confirmed.</p>${planItems(review,'No manual-review reclaim candidates were identified in this scan.')}</section><div class="notice" style="margin-top:12px">${held.length} protected or intentional-tooling finding(s) are excluded from the actionable plan. Open Findings to inspect them; they remain visible precisely so valuable development, cybersecurity, VM, container, and forensic data is not mistaken for junk.</div>`;
}

function treemap(rows){
  let total=rows.reduce((n,x)=>n+(Number(x.size_bytes)||0),0)||1;
  return `<div class="chart"><h3>Retained folder treemap</h3><div style="display:flex;flex-wrap:wrap;gap:4px;min-height:260px;align-content:stretch">${rows.map((x,i)=>{let weight=Math.max(7,(Number(x.size_bytes)||0)/total*100);return `<div title="${esc(x.path)} — ${bytes(x.size_bytes)}" style="flex:${weight} 1 ${Math.max(90,weight*8)}px;min-height:${70+(i%3)*18}px;border:1px solid var(--border);border-radius:8px;padding:8px;background:linear-gradient(135deg,rgba(188,152,162,.18),rgba(192,112,135,.10));overflow:hidden"><b>${bytes(x.size_bytes)}</b><div class="path">${esc(x.path)}</div></div>`}).join('')}</div><div class="small" style="margin-top:8px">Area is proportional only within the retained top-folder set, not the entire filesystem.</div></div>`;
}

function overview(){
  let s=REPORT.stats,total=s.filesystem_total_bytes||0,used=s.filesystem_used_bytes||0,pct=total?Math.min(100,used/total*100):0;
  let dirRows=(REPORT.top_directories||[]).filter(x=>x.path!==s.root).slice(0,18);
  let dirs=dirRows.slice(0,12).map(x=>({label:x.path,value:x.size_bytes}));
  let exts=(REPORT.extension_summary||[]).slice(0,12).map(x=>({label:x.extension,value:x.bytes}));
  let ages=(REPORT.age_summary||[]).map(x=>({label:x.bucket+' ('+Number(x.files).toLocaleString()+' files)',value:x.bytes}));
  
  // Calculate category breakdowns
  let catCounts={},catBytes={},catReclaim={};
  for(let f of (REPORT.findings||[])){
    let cg=getCategoryGroup(f);
    catCounts[cg]=(catCounts[cg]||0)+1;
    catBytes[cg]=(catBytes[cg]||0)+(f.size_bytes||0);
    catReclaim[cg]=(catReclaim[cg]||0)+(f.estimated_reclaimable_bytes||0);
  }

  // 4 Care Pillar metrics
  let totalReclaim=(REPORT.findings||[]).reduce((a,c)=>a+(c.estimated_reclaimable_bytes||0),0);
  let defColl=getCollector('defender_status');
  let defOk=defColl&&defColl.ok&&defColl.data?.Status?.RealTimeProtectionEnabled!==false;
  let privColl=getCollector('privacy_consent_store');
  let privCount=0;
  if(privColl&&privColl.ok&&privColl.data){for(let k in privColl.data)privCount+=(privColl.data[k]||[]).length;}
  let protMetric=defColl?(defOk?'Protected':'Attention needed'):(privCount?privCount+' permissions':'Audited');
  let memColl=getCollector('system_memory_status');
  let memLoad=memColl&&memColl.ok&&memColl.data?.memory_load_pct!=null?memColl.data.memory_load_pct+'% RAM load':((REPORT.processes||[]).length?(REPORT.processes||[]).length+' processes':'Audited');
  let appCount=(REPORT.applications||[]).length;
  let orphColl=getCollector('orphaned_app_data');
  let orphCount=orphColl&&orphColl.ok&&Array.isArray(orphColl.data)?orphColl.data.length:0;
  let appMetric=appCount?`${appCount} apps`+(orphCount?` · ${orphCount} leftovers`:''):'Audited';

  let dupBytes=(REPORT.duplicates||[]).reduce((a,c)=>a+(c.reclaimable_bytes||0),0);
  let largeFilesCount=(REPORT.top_files||[]).filter(x=>(x.size_bytes||0)>=500*1024*1024).length;
  let clutterMetric=dupBytes>0?`${bytes(dupBytes)} duplicate waste`:(largeFilesCount?`${largeFilesCount} large files`:'Space Lens mapped');
  let aiMetric=AI_RESULT ? `Score: ${AI_RESULT.overall_score}/100` : 'Ready to analyze';

  let hiberColl=getCollector('hibernation_pagefile_intelligence');
  let hiberData=(hiberColl&&hiberColl.ok&&hiberColl.data)||{};
  let doColl=getCollector('delivery_optimization_status');
  let doData=(doColl&&doColl.ok&&doColl.data)||{};
  let batColl=getCollector('battery_power_health');
  let batData=(batColl&&batColl.ok&&batColl.data)||{};
  let dumpsColl=getCollector('crash_dumps_inventory');
  let dumpsData=(dumpsColl&&dumpsColl.ok&&dumpsColl.data)||{};
  let rbColl=getCollector('recycle_bin_metrics');
  let rbData=(rbColl&&rbColl.ok&&rbColl.data)||{};
  let driveMediaColl=getCollector('drive_media_types');
  let driveMediaData=(driveMediaColl&&driveMediaColl.ok&&driveMediaColl.data)||{};
  let wslColl=getCollector('wsl_docker_vhdx');
  let wslData=(wslColl&&wslColl.ok&&wslColl.data)||{};
  let cloudSyncColl=getCollector('cloud_sync_residue');
  let cloudSyncData=(cloudSyncColl&&cloudSyncColl.ok&&cloudSyncColl.data)||{};
  let pkgStoresColl=getCollector('legacy_package_stores');
  let pkgStoresData=(pkgStoresColl&&pkgStoresColl.ok&&pkgStoresColl.data)||{};

  let aiBanner = `
    <div class="panel ai-overview-banner" style="margin-top:16px;padding:18px 22px;border-left:4px solid #764a57;background:linear-gradient(135deg,rgba(118,74,87,0.12),rgba(174,131,143,0.08));display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:16px;border-radius:18px">
      <div style="display:flex;align-items:center;gap:16px">
        <div style="width:46px;height:46px;border-radius:14px;background:linear-gradient(135deg,#764a57,#ae838f);display:flex;align-items:center;justify-content:center;color:#fff;font-size:22px;flex-shrink:0;box-shadow:0 6px 18px rgba(118,74,87,0.35)">✦</div>
        <div>
          <div style="font-weight:750;font-size:16px;display:flex;align-items:center;gap:10px;flex-wrap:wrap">
            <span>AI Audit Advisor</span>
            ${AI_RESULT ? `
              <span class="badge" style="background:${AI_RESULT.overall_score>=80?'#8fe0a8':(AI_RESULT.overall_score>=60?'#ffd166':'#ef476f')};color:#000;font-weight:800;font-size:12px;padding:3px 10px;border-radius:12px">
                System Wellness: ${AI_RESULT.overall_score}/100
              </span>
            ` : `
              <span class="badge" style="background:rgba(255,255,255,0.1);color:var(--fg);font-size:11px">Ready to analyze</span>
            `}
          </div>
          <div class="small" style="margin-top:4px;color:var(--muted);line-height:1.4">
            ${AI_RESULT ? `
              <b>${(AI_RESULT.critical_actions||[]).length}</b> critical action(s) · <b>${(AI_RESULT.quick_wins||[]).length}</b> quick win(s) · <b>${(AI_RESULT.safety_warnings||[]).length}</b> developer invariants guarded
            ` : `
              Synthesize Windows storage findings, Defender posture, RAM loads, and developer toolchain invariants using OpenAI, Claude, Gemini, or private local Ollama.
            `}
          </div>
        </div>
      </div>
      <div style="display:flex;gap:10px;flex-wrap:wrap">
        ${AI_RESULT ? `
          <button type="button" class="primary" style="border:none;padding:10px 18px;border-radius:12px;font-weight:700" onclick="navigatePage('ai')">✦ View Full AI Review</button>
        ` : `
          <button type="button" class="primary" style="border:none;padding:10px 18px;border-radius:12px;font-weight:700" onclick="runAIReview()" ${AI_RUNNING?'disabled':''}>
            ${AI_RUNNING ? '⏳ Analyzing Telemetry...' : '✦ Run AI Analysis Now'}
          </button>
          <button type="button" class="secondary" style="padding:10px 14px;border-radius:12px" onclick="navigatePage('ai')">⚙ Configure Engine</button>
        `}
      </div>
    </div>
  `;

  let pillarGrid=`
    <div class="pillar-grid" style="margin-top:16px">
      <div class="pillar-card cleanup-pillar" onclick="navigatePage('cleanup')" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();navigatePage('cleanup')}" role="button" tabindex="0" title="Open Cleanup module">
        <div class="pillar-head">
          <span class="pillar-title">Cleanup</span>
          <div class="pillar-icon"><svg viewBox="0 0 24 24" width="26" height="26"><use href="#cmm-ico-clean"/></svg></div>
        </div>
        <div class="pillar-sub">System caches, build folders, browser temp &amp; logs</div>
        <div class="pillar-metric">${totalReclaim>0?bytes(totalReclaim)+' reclaim':(REPORT.findings||[]).length+' findings'}</div>
      </div>
      <div class="pillar-card protection-pillar" onclick="navigatePage('protection')" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();navigatePage('protection')}" role="button" tabindex="0" title="Open Protection module">
        <div class="pillar-head">
          <span class="pillar-title">Protection</span>
          <div class="pillar-icon"><svg viewBox="0 0 24 24" width="26" height="26"><use href="#cmm-ico-protection"/></svg></div>
        </div>
        <div class="pillar-sub">Defender status, app privacy permissions &amp; binary trust</div>
        <div class="pillar-metric" style="color:${defOk?'var(--good)':'var(--warn)'}">${protMetric}</div>
      </div>
      <div class="pillar-card performance-pillar" onclick="navigatePage('performance')" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();navigatePage('performance')}" role="button" tabindex="0" title="Open Performance module">
        <div class="pillar-head">
          <span class="pillar-title">Performance</span>
          <div class="pillar-icon"><svg viewBox="0 0 24 24" width="26" height="26"><use href="#cmm-ico-performance"/></svg></div>
        </div>
        <div class="pillar-sub">Memory load, startup items &amp; maintenance routines</div>
        <div class="pillar-metric">${memLoad}</div>
      </div>
      <div class="pillar-card applications-pillar" onclick="navigatePage('applications')" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();navigatePage('applications')}" role="button" tabindex="0" title="Open Applications module">
        <div class="pillar-head">
          <span class="pillar-title">Applications</span>
          <div class="pillar-icon"><svg viewBox="0 0 24 24" width="26" height="26"><use href="#cmm-ico-applications"/></svg></div>
        </div>
        <div class="pillar-sub">Installed software footprints &amp; orphaned leftovers</div>
        <div class="pillar-metric">${appMetric}</div>
      </div>
      <div class="pillar-card clutter-pillar" onclick="navigatePage('clutter')" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();navigatePage('clutter')}" role="button" tabindex="0" title="Open My Clutter module">
        <div class="pillar-head">
          <span class="pillar-title">My Clutter</span>
          <div class="pillar-icon"><svg viewBox="0 0 24 24" width="26" height="26"><use href="#cmm-ico-clutter"/></svg></div>
        </div>
        <div class="pillar-sub">Space Lens tree, exact duplicates &amp; large old files</div>
        <div class="pillar-metric">${clutterMetric}</div>
      </div>
      <div class="pillar-card ai-pillar" onclick="navigatePage('ai')" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();navigatePage('ai')}" role="button" tabindex="0" title="Open AI Advisor module">
        <div class="pillar-head">
          <span class="pillar-title">AI Advisor</span>
          <div class="pillar-icon"><svg viewBox="0 0 24 24" width="26" height="26"><use href="#cmm-ico-ai"/></svg></div>
        </div>
        <div class="pillar-sub">AI triage, system wellness score &amp; PowerShell recipes</div>
        <div class="pillar-metric" style="color:#cfb1b9">${aiMetric}</div>
      </div>
    </div>
  `;

  let sysIntelCards = `
    <div style="margin-top:20px">
      <div style="display:flex;justify-content:space-between;align-items:baseline;margin-bottom:8px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Open-Source Windows Intelligence Telemetry</h3>
        <span class="small">Dism++, PrivaZer, Stacer &amp; Microsoft Sysinternals collectors</span>
      </div>
      <div class="grid" style="grid-template-columns:repeat(auto-fit, minmax(240px, 1fr));gap:12px">
        <div class="panel" style="padding:14px;border-radius:14px">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
            <span style="font-weight:700;font-size:13px">Dism++ Hibernation Sizing</span>
            <span class="small mono">${esc(hiberData.drive||'C:')}</span>
          </div>
          <div style="font-size:16px;font-weight:800;color:var(--primary)">${bytes(hiberData.hiberfil_bytes||0)}</div>
          <div class="small" style="margin-top:2px;color:var(--muted)">Mode: <b>${esc(hiberData.hiber_file_type||'Standard')}</b></div>
          ${hiberData.potential_reduced_savings_bytes > 0 ? `<div class="small safe" style="font-weight:700;margin-top:4px">Save ~${bytes(hiberData.potential_reduced_savings_bytes)} in Reduced Mode</div>` : ''}
        </div>

        <div class="panel" style="padding:14px;border-radius:14px">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
            <span style="font-weight:700;font-size:13px">Delivery Optimization P2P</span>
            <span class="badge ${doData.bytes_uploaded_to_peers>1024*1024*1024?'review':'safe'}">${doData.cache_size_bytes!=null?bytes(doData.cache_size_bytes):'Ready'}</span>
          </div>
          <div style="font-size:16px;font-weight:800">${bytes(doData.cache_size_bytes||0)}</div>
          <div class="small" style="margin-top:2px;color:var(--muted)">Uploaded to Peers: <b>${bytes(doData.bytes_uploaded_to_peers||0)}</b></div>
        </div>

        <div class="panel" style="padding:14px;border-radius:14px">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
            <span style="font-weight:700;font-size:13px">Crash Dumps &amp; Recycle Bin</span>
            <span class="small mono">${dumpsData.total_dumps_count||0} dumps</span>
          </div>
          <div style="font-size:16px;font-weight:800">${bytes((dumpsData.total_size_bytes||0)+(rbData.total_size_bytes||0))}</div>
          <div class="small" style="margin-top:2px;color:var(--muted)">WER Dumps: <b>${bytes(dumpsData.total_size_bytes||0)}</b> · Recycle Bin: <b>${bytes(rbData.total_size_bytes||0)}</b></div>
        </div>

        ${batData.is_battery_present ? `
          <div class="panel" style="padding:14px;border-radius:14px">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
              <span style="font-weight:700;font-size:13px">Battery &amp; Power Health</span>
              <span class="badge ${batData.wear_level_percent>30?'review':'safe'}">${batData.charge_percent!=null?batData.charge_percent+'%':''}</span>
            </div>
            <div style="font-size:16px;font-weight:800">${esc(batData.status||'Active')}</div>
            <div class="small" style="margin-top:2px;color:var(--muted)">Wear Level: <b>${batData.wear_level_percent!=null?batData.wear_level_percent+'%':'Good'}</b></div>
          </div>
        ` : `
          <div class="panel" style="padding:14px;border-radius:14px">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
              <span style="font-weight:700;font-size:13px">Hardware ConsentStore</span>
              <span class="safe">${privCount} permissions</span>
            </div>
            <div style="font-size:16px;font-weight:800">${privCount} Granted</div>
            <div class="small" style="margin-top:2px;color:var(--muted)">Webcam, microphone &amp; location access</div>
          </div>
        `}

        <div class="panel" style="padding:14px;border-radius:14px">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
            <span style="font-weight:700;font-size:13px">Drive Media &amp; Seek Penalty</span>
            <span class="badge ${driveMediaData.root_is_mechanical ? 'review' : 'safe'}">${esc(driveMediaData.root_drive || 'Root')}</span>
          </div>
          <div style="font-size:16px;font-weight:800">${driveMediaData.root_is_mechanical ? 'Mechanical HDD' : (driveMediaData.root_media_type || 'SSD / NVMe')}</div>
          <div class="small" style="margin-top:2px;color:var(--muted)">
            ${driveMediaData.root_is_mechanical ? `<b>${driveMediaData.root_spindle_speed || 5400} RPM</b> · Seek Penalty: <b>~${driveMediaData.root_seek_penalty_factor || 4.0}x</b>` : 'Solid State Media (Zero rotational latency)'}
          </div>
        </div>

        ${wslData.total_vhdx_bytes > 0 ? `
          <div class="panel" style="padding:14px;border-radius:14px">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
              <span style="font-weight:700;font-size:13px">WSL2 / Docker VHDX</span>
              <span class="badge ${wslData.total_vhdx_bytes > 4*1024*1024*1024 ? 'review' : 'safe'}">${wslData.total_vhdx_count} disks</span>
            </div>
            <div style="font-size:16px;font-weight:800">${bytes(wslData.total_vhdx_bytes)}</div>
            <div class="small" style="margin-top:2px;color:var(--muted)">Dynamic disks never auto-shrink; compaction reclaims host space.</div>
          </div>
        ` : ''}

        ${(cloudSyncData.total_bytes > 0 || pkgStoresData.obsolete_bytes_total > 0) ? `
          <div class="panel" style="padding:14px;border-radius:14px">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
              <span style="font-weight:700;font-size:13px">Stale Sync &amp; Legacy Stores</span>
              <span class="badge safe">Tier 1 Safe</span>
            </div>
            <div style="font-size:16px;font-weight:800">${bytes((cloudSyncData.total_bytes || 0) + (pkgStoresData.obsolete_bytes_total || 0))}</div>
            <div class="small" style="margin-top:2px;color:var(--muted)"><b>${((cloudSyncData.total_files || 0) + (pkgStoresData.obsolete_files_total || 0)).toLocaleString()}</b> files causing filesystem latency</div>
          </div>
        ` : ''}
      </div>
    </div>
  `;

  let catCards='';
  let order=['system_temp','dev_build','ai_ml','browser_app','apps_installers','virtualization','app_leftovers','system_maintenance','privacy_permissions','diagnostics','other'];
  for(let cid of order){
    let count=catCounts[cid]||0;
    if(!count)continue;
    let meta=CATEGORY_META[cid]||{title:cid,icon:'·',desc:''};
    let sz=catBytes[cid]||0,rc=catReclaim[cid]||0;
    catCards+=`
      <div class="overview-cat-card" onclick="switchCategory('${cid}')" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();switchCategory('${cid}')}" role="button" tabindex="0" title="Open ${esc(meta.title)} findings">
        <div class="overview-cat-top">
          <div class="overview-cat-title"><span style="font-size:18px">${meta.icon}</span> ${esc(meta.title)}</div>
          <div class="overview-cat-size">${bytes(sz)}</div>
        </div>
        <div class="small" style="line-height:1.4">${esc(meta.desc)}</div>
        <div style="display:flex;justify-content:space-between;align-items:center;border-top:1px dashed var(--border);padding-top:8px;margin-top:4px">
          <span class="overview-cat-count">${count} findings</span>
          ${rc>0?`<span class="safe" style="font-weight:700;font-size:12px">Est. ${bytes(rc)} reclaim</span>`:''}
        </div>
      </div>
    `;
  }

  return `${decisionBrief()}
    ${aiBanner}
    ${pillarGrid}
    ${sysIntelCards}
    <div class="chart">
      <h3>Volume capacity</h3>
      <div><b>${bytes(used)}</b> used of ${bytes(total)} · <span class="safe">${bytes(s.filesystem_free_bytes)} free</span></div>
      <div class="diskbar"><i style="width:${pct}%"></i></div>
      <div class="small">Scanned ${esc(REPORT.profile)} profile in ${Number(s.duration_seconds||0).toFixed(1)}s. Logical file bytes traversed can differ from allocated volume usage because of filesystem metadata, sparse/compressed files, reparse handling, restore data and inaccessible locations.</div>
    </div>
    ${catCards?`
    <div style="margin-top:18px">
      <div style="display:flex;justify-content:space-between;align-items:baseline;margin-bottom:6px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Findings by Category</h3>
        <span class="small">Click any category to inspect individual findings</span>
      </div>
      <div class="overview-cats">${catCards}</div>
    </div>`:''}
    <div style="margin-top:16px">${treemap(dirRows)}</div>
    <div class="twocol" style="margin-top:16px">${barChart('Largest retained folders',dirs)}${barChart('Largest file types',exts)}</div>
    <div style="margin-top:16px">${barChart('File age distribution',ages)}</div>
    ${depthMatrix()}
  `;
}

function findings(){
  let allRows=[...(REPORT.findings||[])];
  let disp=$('#findDisp')?.value||'',q=($('#findQ')?.value||'').toLowerCase(),sort=$('#findSort')?.value||'score';
  
  // Filter by disposition & query first
  let filtered=allRows;
  if(disp){
    if(disp.startsWith('tier:')){
      let reqT=Number(disp.split(':')[1]);
      filtered=filtered.filter(x=>(x.tier||(x.disposition==='probably_safe_cleanup'?1:(x.disposition==='manual_review'?2:3)))===reqT);
    } else {
      filtered=filtered.filter(x=>x.disposition===disp);
    }
  }
  if(q)filtered=filtered.filter(x=>(x.title+' '+x.path+' '+x.category+' '+(x.related_to||[]).join(' ')+' '+(x.why_it_exists||'')+' '+(x.recommendation||'')).toLowerCase().includes(q));

  // Category counts under active filters
  let catCounts={all:filtered.length};
  for(let f of filtered){
    let cg=getCategoryGroup(f);
    catCounts[cg]=(catCounts[cg]||0)+1;
  }

  // Build category filter pills
  let order=['system_temp','dev_build','ai_ml','browser_app','apps_installers','virtualization','diagnostics','other'];
  let pills=`<div class="cat-bar"><button type="button" class="cat-pill ${selectedCategory==='all'?'active':''}" onclick="selectCat('all')">All Categories <span class="sub">(${catCounts.all||0})</span></button>`;
  for(let cid of order){
    let count=catCounts[cid]||0;
    if(!count)continue;
    let meta=CATEGORY_META[cid]||{title:cid,icon:'·'};
    pills+=`<button type="button" class="cat-pill ${selectedCategory===cid?'active':''}" onclick="selectCat('${cid}')">${meta.icon} ${esc(meta.title)} <span class="sub">(${count})</span></button>`;
  }
  pills+=`</div>`;

  // Apply selected category filter
  let displayRows=selectedCategory==='all'?filtered:filtered.filter(x=>getCategoryGroup(x)===selectedCategory);

  // Sort
  displayRows.sort((a,b)=>sort==='size'?(b.size_bytes-a.size_bytes):sort==='reclaim'?((b.estimated_reclaimable_bytes||0)-(a.estimated_reclaimable_bytes||0)):((b.priority_score||0)-(a.priority_score||0)));

  let totalReclaim=displayRows.reduce((acc,x)=>acc+(x.estimated_reclaimable_bytes||0),0);

  let toolbar=`<div class="toolbar"><input id="findQ" placeholder="Filter title, path, category, tooling…" value="${esc(q)}"><select id="findDisp"><option value="">All Tiers &amp; Dispositions</option><option value="tier:1" ${disp==='tier:1'?'selected':''}>Tier 1: Probably Safe</option><option value="tier:2" ${disp==='tier:2'?'selected':''}>Tier 2: Manual Review</option><option value="tier:3" ${disp==='tier:3'?'selected':''}>Tier 3: Protected Tooling</option>${['probably_safe_cleanup','manual_review','intentional_tooling','do_not_touch','informational'].map(x=>`<option value="${x}" ${disp===x?'selected':''}>${label(x)}</option>`).join('')}</select><select id="findSort"><option value="score" ${sort==='score'?'selected':''}>Priority score</option><option value="reclaim" ${sort==='reclaim'?'selected':''}>Reclaimable size</option><option value="size" ${sort==='size'?'selected':''}>Observed size</option></select><span class="small">${displayRows.length} findings · ${bytes(totalReclaim)} reclaimable</span></div>`;

  if(!displayRows.length){
    return pills+toolbar+'<div class="notice">No records were returned for this section.</div>';
  }

  // Group by category for structured presentation
  let groups={};
  for(let f of displayRows.slice(0,300)){
    let cg=getCategoryGroup(f);
    if(!groups[cg])groups[cg]=[];
    groups[cg].push(f);
  }

  let body='';
  let groupOrder=selectedCategory==='all'?order:[selectedCategory];
  for(let cid of groupOrder){
    let gRows=groups[cid];
    if(!gRows||!gRows.length)continue;
    let meta=CATEGORY_META[cid]||{title:cid,icon:'·',desc:''};
    let gBytes=gRows.reduce((acc,x)=>acc+(x.size_bytes||0),0);
    let gReclaim=gRows.reduce((acc,x)=>acc+(x.estimated_reclaimable_bytes||0),0);

    body+=`<div class="cat-section">`;
    body+=`<div class="cat-section-header"><div><h4 class="cat-section-title">${meta.icon} ${esc(meta.title)}</h4><div class="cat-section-desc">${esc(meta.desc)}</div></div><div class="cat-section-badge"><span>${gRows.length} items · ${bytes(gBytes)} total</span>${gReclaim>0?`<span style="color:var(--good)"> · ${bytes(gReclaim)} est. reclaim</span>`:''}</div></div>`;

    for(let f of gRows){
      let pScore=Number(f.priority_score||0).toFixed(0);
      let pColor=pScore>=75?'var(--good)':pScore>=45?'var(--warn)':'var(--text-muted)';
      body+=`
        <div class="finding-card">
          <div class="finding-top">
            <div class="finding-title-box">
              <div class="finding-title">
                <span class="badge ${f.tier===1?'safe':(f.tier===2?'review':'danger')}" style="font-weight:750;font-size:10px;margin-right:4px">Tier ${f.tier||(f.disposition==='probably_safe_cleanup'?1:(f.disposition==='manual_review'?2:3))}</span>
                <span>${esc(f.title)}</span>
                <span class="pill ${cls(f.disposition)}">${label(f.disposition)}</span>
                ${f.age_days!=null?`<span class="small" style="background:rgba(255,255,255,.05);padding:2px 8px;border-radius:6px">age ${age(f.age_days)}</span>`:''}
              </div>
              <div class="small">${esc(f.category)}${(f.related_to||[]).length?` · ${esc(f.related_to.join(', '))}`:''}</div>
            </div>
            <div class="finding-sizes">
              <div>
                <b style="font-size:16px;display:block">${bytes(f.size_bytes)}</b>
                <span class="small">Observed</span>
              </div>
              <div class="finding-reclaim">
                <b>${bytes(f.estimated_reclaimable_bytes)}</b>
                <span>Est. Reclaim</span>
              </div>
              <div style="text-align:center;min-width:44px">
                <strong style="font-size:18px;color:${pColor}">${pScore}</strong>
                <span class="small" style="display:block">/100</span>
              </div>
            </div>
          </div>

          <div class="finding-path-bar">
            <span class="finding-path-text" title="${esc(f.path)}">${esc(f.path)}</span>
            <button type="button" class="copy-btn" onclick="copyPath(this,${JSON.stringify(f.path)})" title="Copy absolute path">Copy</button>
          </div>

          <div class="explain-grid">
            <div class="explain-card">
              <div class="explain-card-lbl"><span>i</span> Why It Exists</div>
              <p class="explain-card-txt">${esc(f.why_it_exists||'Not specified')}</p>
            </div>
            <div class="explain-card">
              <div class="explain-card-lbl"><span>🎯</span> Recommended Action</div>
              <p class="explain-card-txt">${esc(f.recommendation||'Review before removal')}</p>
            </div>
            <div class="explain-card">
              <div class="explain-card-lbl"><span>⚠️</span> Risk If Removed</div>
              <p class="explain-card-txt">${esc(f.removal_risk||'Potential service disruption')}</p>
            </div>
          </div>

          <details class="finding-tech">
            <summary>Technical Details & Evidence</summary>
            <div class="tech-pills">
              <span class="tech-pill">Risk: <b>${esc(f.risk||'unknown')}</b></span>
              <span class="tech-pill">Confidence: <b>${esc(f.confidence||'unknown')}</b></span>
              <span class="tech-pill">Basis: <b>${esc(f.evidence?.reclaim_basis||'triage heuristics')}</b></span>
              ${f.evidence?.scope_type?`<span class="tech-pill">Scope: <b>${esc(f.evidence.scope_type)}</b></span>`:''}
              ${(f.related_to||[]).length?`<span class="tech-pill">Related: <b>${esc(f.related_to.join(', '))}</b></span>`:''}
            </div>
          </details>
        </div>
      `;
    }
    body+=`</div>`;
  }

  return pills + toolbar + body;
}

function duplicates(){
  let rows=REPORT.duplicates||[];
  if(!rows.length)return '<div class="small">No exact duplicate groups were verified at this profile/threshold.</div>';
  return rows.slice(0,150).map((d,i)=>`<div class="dupcard"><div style="display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap"><div><b>Duplicate group ${i+1}</b><div class="small mono">SHA-256 ${esc(d.sha256)}</div></div><div><b>${bytes(d.reclaimable_bytes)} potentially reclaimable</b><div class="small">${d.paths.length} paths · ${d.distinct_file_instances} distinct file instances · ${bytes(d.size_bytes_each)} each</div></div></div>${d.note?`<div class="notice" style="margin-top:8px">${esc(d.note)}</div>`:''}<div class="paths">${d.paths.map(p=>`<div class="path">${esc(p)}</div>`).join('')}</div></div>`).join('');
}

function tooling(){
  let rows=REPORT.project_artifacts||[];
  return simpleTable(rows,[['Size',x=>bytes(x.size_bytes)],['Type',x=>`<b>${esc(x.artifact_type)}</b><div class="small">${esc((x.related_to||[]).join(', '))}</div>`],['Age',x=>age(x.age_days)],['Rebuildable',x=>x.rebuildable?'<span class="safe">Likely</span>':'<span class="warn">Not assumed</span>'],['Path / project',x=>`<div class="path">${esc(x.path)}</div>${x.project_root?`<div class="small">Project: <span class="mono">${esc(x.project_root)}</span><br>Markers: ${esc((x.project_markers||[]).join(', '))}</div>`:''}`,'pathcell']]);
}

function collectors(){
  return (REPORT.collectors||[]).map(c=>`<details class="collector"><summary><span class="${c.applicable===false?'small':(c.ok?'safe':'review')}">${c.applicable===false?'–':(c.ok?'●':'○')}</span> <b>${esc(c.name)}</b>${c.error?` <span class="small">— ${esc(c.error)}</span>`:''}</summary><pre>${esc(typeof c.data==='string'?c.data:JSON.stringify(c.data,null,2))}</pre></details>`).join('');
}

function compareView(){
  let box=`<div class="comparebox"><b>Compare with a previous ReconSpace JSON report</b><div class="small">The file is read locally by this browser page; ReconSpace does not automatically store scan history. Maximum import size: 64 MiB.</div><div class="field" style="margin-top:10px"><label for="priorFile">Previous report JSON</label><input id="priorFile" type="file" accept=".json,application/json"></div></div><div id="compareResults" style="margin-top:12px" aria-live="polite"></div>`;
  setTimeout(bindCompare,0);
  return box;
}

function mapBy(rows,key){
  let m=new Map();
  for(let r of rows||[])m.set(key(r),r);
  return m;
}

function deltaClass(n){return n>0?'plus':n<0?'minus':''}

function clientCompare(oldr,newr){
  let os=oldr.stats||{},ns=newr.stats||{},oldRoot=String(os.root||'').replaceAll('/','\\').replace(/\\+$/,'').toLowerCase(),newRoot=String(ns.root||'').replaceAll('/','\\').replace(/\\+$/,'').toLowerCase(),sameRoot=oldRoot&&oldRoot===newRoot,free=(sameRoot&&typeof os.filesystem_free_bytes==='number'&&typeof ns.filesystem_free_bytes==='number')?ns.filesystem_free_bytes-os.filesystem_free_bytes:null;
  let oldd=mapBy(oldr.top_directories,x=>(x.path||'').toLowerCase()),newd=mapBy(newr.top_directories,x=>(x.path||'').toLowerCase()),deltas=[];
  for(let k of new Set([...oldd.keys(),...newd.keys()])){let a=oldd.get(k)?.size_bytes||0,b=newd.get(k)?.size_bytes||0;if(a!==b)deltas.push({path:(newd.get(k)||oldd.get(k)).path,before:a,after:b,delta:b-a})}
  deltas.sort((a,b)=>Math.abs(b.delta)-Math.abs(a.delta));
  let oldf=mapBy(oldr.findings,x=>((x.title||'')+'|'+(x.path||'')).toLowerCase()),newf=mapBy(newr.findings,x=>((x.title||'')+'|'+(x.path||'')).toLowerCase()),added=[...newf.keys()].filter(k=>!oldf.has(k)).map(k=>newf.get(k)),resolved=[...oldf.keys()].filter(k=>!newf.has(k)).map(k=>oldf.get(k));
  let h=`<div class="grid"><div class="metric"><span>Free-space change</span><b class="delta ${deltaClass(-Number(free||0))}">${free==null?'Unknown':(free>=0?'+':'')+bytes(free)}</b><span>positive = more free space</span></div><div class="metric"><span>New findings</span><b>${added.length}</b><span>appeared since prior report</span></div><div class="metric"><span>Resolved findings</span><b>${resolved.length}</b><span>no longer reported</span></div></div><h3>Largest retained-folder changes</h3>`;
  h+=simpleTable(deltas.slice(0,40),[['Delta',x=>`<span class="delta ${deltaClass(x.delta)}">${x.delta>0?'+':''}${bytes(x.delta)}</span>`],['Before',x=>bytes(x.before)],['After',x=>bytes(x.after)],['Path',x=>esc(x.path),'pathcell']]);
  h+=`<div class="twocol" style="margin-top:12px"><div class="chart"><h3>New findings</h3>${added.sort((a,b)=>(b.size_bytes||0)-(a.size_bytes||0)).slice(0,30).map(x=>`<div style="margin:7px 0"><b>${esc(x.title)}</b> · ${bytes(x.size_bytes)}<div class="path">${esc(x.path)}</div></div>`).join('')||'<span class="small">None</span>'}</div><div class="chart"><h3>Resolved findings</h3>${resolved.sort((a,b)=>(b.size_bytes||0)-(a.size_bytes||0)).slice(0,30).map(x=>`<div style="margin:7px 0"><b>${esc(x.title)}</b> · ${bytes(x.size_bytes)}<div class="path">${esc(x.path)}</div></div>`).join('')||'<span class="small">None</span>'}</div></div><div class="notice" style="margin-top:12px">Folder changes compare each report's retained top-N directories, not every filesystem object. ${sameRoot?'Free-space delta is shown because both reports use the same scan root.':'Free-space delta is suppressed because the scan roots differ.'}</div>`;
  return h;
}

function validateImportedReport(value){
  if(!value||typeof value!=='object'||Array.isArray(value))throw new Error('Expected a JSON report object');
  if(!value.stats||typeof value.stats!=='object'||Array.isArray(value.stats))throw new Error('Missing stats object');
  for(let key of ['top_directories','findings']){
    let rows=value[key];
    if(rows===undefined)continue;
    if(!Array.isArray(rows))throw new Error(`${key} must be an array`);
    if(rows.length>MAX_IMPORTED_SECTION_ROWS)throw new Error(`${key} has too many rows`);
    if(rows.some(row=>!row||typeof row!=='object'||Array.isArray(row)))throw new Error(`${key} entries must be objects`);
  }
  return value;
}

function bindCompare(){
  let input=$('#priorFile');
  if(!input)return;
  input.onchange=async()=>{
    let f=input.files?.[0];
    if(!f)return;
    try{
      if(f.size>MAX_IMPORTED_REPORT_BYTES)throw new Error(`Report is too large (${bytes(f.size)}; maximum 64 MiB)`);
      previousReport=validateImportedReport(JSON.parse(await f.text()));
      $('#compareResults').innerHTML=clientCompare(previousReport,REPORT);
    }catch(e){
      previousReport=null;
      $('#compareResults').innerHTML=`<div class="notice error">Could not read report: ${esc(e.message)}</div>`;
    }
  };
}

function ownership(){return simpleTable(REPORT.application_footprints||[],[['Combined',x=>bytes((x.installed_size_bytes||0)+(x.related_data_bytes||0))],['Application',x=>`<b>${esc(x.name)}</b><div class="small">${esc(x.publisher)} · ${esc(x.version)} · confidence ${esc(x.ownership_confidence)}</div>`],['Evidence',x=>`<div>Active: ${(x.active_processes||[]).map(esc).join(', ')||'none observed'}</div><div class="small">Startup ${Number((x.startup_items||[]).length)} · services ${Number((x.services||[]).length)} · tasks ${Number((x.scheduled_tasks||[]).length)} · prefetch ${Number((x.execution_evidence||[]).length)}</div>`],['Related data',x=>`${bytes(x.related_data_bytes||0)}<div class="small">${esc((x.related_paths||[]).slice(0,8).join(' | '))}</div>`],['Interpretation',x=>esc(x.review_note)]])}
function processes(){return simpleTable(REPORT.processes||[],[['Working set',x=>bytes(x.working_set_bytes)],['PID',x=>esc(x.pid)],['Process',x=>`<b>${esc(x.name)}</b><div class="small">${esc(x.owner||'owner unavailable')}</div>`],['Executable',x=>esc(x.executable_path),'pathcell'],['Command line',x=>esc(x.command_line),'pathcell']])}
function trust(){return simpleTable(REPORT.binary_trust||[],[['Status',x=>`<b class="${String(x.signature_status||'').toLowerCase()==='valid'?'safe':'review'}">${esc(x.signature_status||'Unknown')}</b><div class="small">${x.exists===false?'missing target':''}</div>`],['Sources',x=>esc((x.source_kinds||[]).join(', '))],['Signer',x=>`<div>${esc(x.signer_subject||'')}</div><div class="small">${esc(x.signer_issuer||'')}</div>`],['SHA-256',x=>esc(x.sha256||'(not requested)'),'pathcell'],['Path',x=>esc(x.path),'pathcell']])}
function permissions(){return simpleTable(REPORT.path_security||[],[['Signal',x=>x.broad_write_detected?'<span class="review">BROAD WRITE</span>':'<span class="safe">No broad-write rule detected</span>'],['Owner',x=>esc(x.owner)],['Rules',x=>`${x.access_rule_count||0} total · ${x.explicit_rule_count||0} explicit · ${x.deny_rule_count||0} deny`],['Broad identities',x=>esc((x.broad_write_identities||[]).join(' | '))],['Path',x=>esc(x.path),'pathcell']])}
function health(){let h=REPORT.audit_health||{},rules=REPORT.rule_pack_info||{};let out=`${scopeBanner()}<div class="grid"><div class="metric"><span>Coverage score</span><b>${h.coverage_score??'n/a'}</b><span>${esc(h.coverage_grade||'unknown')} · not a system/security score</span></div><div class="metric"><span>Collectors</span><b>${h.collectors_succeeded||0}/${h.collectors_requested||0}</b><span>${h.collectors_failed||0} failed · ${h.collectors_not_applicable||0} not applicable</span></div><div class="metric"><span>Rules</span><b>${rules.rules_loaded||0}</b><span>${rules.matches||0} metadata matches</span></div></div><div class="notice" style="margin-top:12px">${esc(h.interpretation||'')}</div>${depthMatrix()}<div class="twocol" style="margin-top:12px"><div class="chart"><h3>Coverage issues</h3>${(h.issues||[]).map(x=>`<div style="margin:8px 0"><b>${esc(x.severity||'info')}</b> · ${esc(x.message||'')}</div>`).join('')||'<span class="small">None reported.</span>'}</div><div class="chart"><h3>Coverage strengths</h3>${(h.strengths||[]).map(x=>`<div style="margin:8px 0" class="safe">${esc(x)}</div>`).join('')||'<span class="small">No explicit strengths recorded.</span>'}</div></div><h3>Rule packs</h3>`;out+=simpleTable(rules.packs||[],[['Pack',x=>`<b>${esc(x.name)}</b><div class="small">${esc(x.version)} · ${esc(x.source)}</div>`],['Rules',x=>esc(x.rules)],['Matches',x=>esc(x.matches)],['Warnings',x=>esc((x.warnings||[]).join(' | '))]]);return out}

let clutterFilter='all';
function setClutterFilter(f){
  clutterFilter=f;
  render();
}

function cleanupHub(){
  let s=REPORT.stats||{};
  let csColl = getCollector('component_store_analysis');
  let csData = (csColl && csColl.ok && csColl.data) || {};
  let wuColl = getCollector('windows_update_cache');
  let wuData = (wuColl && wuColl.ok && wuColl.data) || {};
  let doColl = getCollector('delivery_optimization_status');
  let doData = (doColl && doColl.ok && doColl.data) || {};
  let dumpsColl = getCollector('crash_dumps_inventory');
  let dumpsData = (dumpsColl && dumpsColl.ok && dumpsColl.data) || {};
  let rbColl = getCollector('recycle_bin_metrics');
  let rbData = (rbColl && rbColl.ok && rbColl.data) || {};
  let totalReclaim=(REPORT.findings||[]).reduce((a,c)=>a+(c.estimated_reclaimable_bytes||0),0);
  let cleanupFindings=(REPORT.findings||[]).filter(f=>['system_temp','dev_build','ai_ml','browser_app','apps_installers','virtualization','app_leftovers'].includes(getCategoryGroup(f)));
  let topReclaimable=[...cleanupFindings].sort((a,b)=>(b.estimated_reclaimable_bytes||0)-(a.estimated_reclaimable_bytes||0)).slice(0,8);

  let cats=[
    {id:'system_temp',title:'System & Windows Temp',icon:'◌',desc:'Windows temp, Delivery Optimization, WER crash dumps, and SoftwareDistribution.'},
    {id:'dev_build',title:'Developer & Build Caches',icon:'⌘',desc:'Node modules, Python virtualenvs, Rust target, Pip/NPM/Cargo caches.'},
    {id:'browser_app',title:'Browser & App Data',icon:'◎',desc:'Chromium and Firefox caches, electron storage, and media buffers.'},
    {id:'ai_ml',title:'AI & Machine Learning Models',icon:'⬡',desc:'PyTorch, Hugging Face, Ollama models, and ComfyUI weights.'},
    {id:'virtualization',title:'Virtual Disks & Containers',icon:'▣',desc:'WSL virtual hard disks (ext4.vhdx), Docker layers, and hypervisor images.'},
    {id:'app_leftovers',title:'Orphaned AppData Leftovers',icon:'⌂',desc:'Residual folders left behind by uninstalled applications.'}
  ];

  let catCards=cats.map(c=>{
    let rows=cleanupFindings.filter(f=>getCategoryGroup(f)===c.id);
    let sz=rows.reduce((a,x)=>a+(x.size_bytes||0),0);
    let rc=rows.reduce((a,x)=>a+(x.estimated_reclaimable_bytes||0),0);
    return `<div class="hub-card">
      <div class="hub-card-head">
        <div>
          <div class="hub-card-title"><span>${c.icon}</span> ${esc(c.title)}</div>
          <div class="hub-card-desc">${esc(c.desc)}</div>
        </div>
      </div>
      <div style="display:flex;justify-content:space-between;align-items:center;margin-top:auto;padding-top:10px;border-top:1px dashed var(--border)">
        <div><b>${bytes(sz)}</b> <span class="small">(${rows.length} items)</span></div>
        ${rc>0?`<span class="safe" style="font-weight:700;font-size:12px">Est. ${bytes(rc)} reclaim</span>`:''}
      </div>
      <div style="margin-top:8px">
        <button type="button" class="secondary" style="font-size:11px;padding:4px 10px;width:100%" onclick="switchCategory('${c.id}')">Inspect findings</button>
      </div>
    </div>`;
  }).join('');

  return `
    <div class="hub-hero">
      <div class="hub-orb" style="background:linear-gradient(135deg,#b44a68,#cb8297)"><svg viewBox="0 0 24 24" width="34" height="34"><use href="#cmm-ico-clean"/></svg></div>
      <div>
        <h2>Cleanup Intelligence</h2>
        <p>Comprehensive audit of disposable system caches, developer artifacts, browser caches, and orphaned application leftovers. Strictly read-only with copyable PowerShell commands.</p>
      </div>
      <div class="hub-metrics">
        <div>
          <span class="hub-metric-val safe">${bytes(totalReclaim)}</span>
          <span class="hub-metric-lbl">Est. Reclaimable</span>
        </div>
        <div>
          <span class="hub-metric-val">${cleanupFindings.length}</span>
          <span class="hub-metric-lbl">Candidates</span>
        </div>
      </div>
    </div>

    <div style="margin-top:20px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Cleanup Categories</h3>
        <span class="small">Click any card to review individual files &amp; findings</span>
      </div>
      <div class="hub-card-grid">${catCards}</div>
    </div>

    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Top Reclaimable Candidates</h3>
        <span class="small">Copy PowerShell command to safely inspect or clean after your own review</span>
      </div>
      ${simpleTable(topReclaimable, [
        ['Item / Path', x => `<b>${esc(x.title)}</b><div class="small mono">${esc(x.path)}</div>`],
        ['Size', x => bytes(x.size_bytes)],
        ['Est. Reclaim', x => `<span class="safe" style="font-weight:700">${bytes(x.estimated_reclaimable_bytes||0)}</span>`],
        ['Disposition', x => `<span class="${cls(x.disposition)}">${label(x.disposition)}</span>`],
        ['Action Recipe', x => `
          <div class="recipe-box" style="margin:0">
            <span class="recipe-code">Get-ChildItem -Path "${esc(x.path)}" -Recurse</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Get-ChildItem -Path \\'${esc(x.path).replace(/'/g, "''")}\\' -Recurse')">Copy</button>
          </div>
        `]
      ])}
    </div>

    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Windows Storage Audit Recipes</h3>
        <span class="small">Standard Microsoft admin inspection commands for storage assessment</span>
      </div>
      <div class="hub-card-grid">
        <div class="hub-card">
          <div class="hub-card-title">🗂 Windows Temp Directory</div>
          <div class="hub-card-desc">Audit temporary files older than 24 hours in user Temp folder.</div>
          <div class="recipe-box">
            <span class="recipe-code">Get-ChildItem $env:TEMP -Recurse -Force -ErrorAction SilentlyContinue | Where-Object LastWriteTime -lt (Get-Date).AddDays(-1) | Measure-Object -Property Length -Sum</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Get-ChildItem $env:TEMP -Recurse -Force -ErrorAction SilentlyContinue | Where-Object LastWriteTime -lt (Get-Date).AddDays(-1) | Measure-Object -Property Length -Sum')">Copy</button>
          </div>
        </div>
        <div class="hub-card">
          <div class="hub-card-title">📦 DISM Component Store Analysis</div>
          <div class="hub-card-desc">
            ${csData.actual_size_bytes ? `<div>WinSxS Actual Physical: <b>${bytes(csData.actual_size_bytes)}</b> (Reported: ${bytes(csData.explorer_reported_bytes)})</div><div style="margin-top:2px">Hardlink Deduplication Savings: <b class="safe">${bytes(csData.hardlink_dedup_savings_bytes)}</b></div><div style="margin-top:2px">Cleanup Recommended: <b class="${csData.cleanup_recommended?'review':'safe'}">${csData.cleanup_recommended?'Yes':'No'}</b></div>` : 'Analyze superseded Windows packages to evaluate WinSxS reclaim potential.'}
          </div>
          <div class="recipe-box">
            <span class="recipe-code">Dism.exe /online /Cleanup-Image /AnalyzeComponentStore</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Dism.exe /online /Cleanup-Image /AnalyzeComponentStore')">Copy</button>
          </div>
        </div>
        <div class="hub-card">
          <div class="hub-card-title">🚀 Windows Update &amp; Delivery Cache</div>
          <div class="hub-card-desc">
            ${wuData.software_distribution_download_bytes != null ? `<div>Update Download Cache: <b>${bytes(wuData.software_distribution_download_bytes)}</b> (${wuData.software_distribution_download_files||0} files)</div><div>Update DataStore: <b>${bytes(wuData.software_distribution_datastore_bytes)}</b></div>` : 'Inspect cached peer delivery bandwidth and downloaded update payloads.'}
          </div>
          <div class="recipe-box">
            <span class="recipe-code">Get-ChildItem "$env:SystemRoot\SoftwareDistribution\Download" -Recurse -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Get-ChildItem &quot;$env:SystemRoot\\SoftwareDistribution\\Download&quot; -Recurse -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum')">Copy</button>
          </div>
        </div>
        <div class="hub-card">
          <div class="hub-card-title">🌐 Delivery Optimization P2P Cache</div>
          <div class="hub-card-desc">
            ${doData.cache_size_bytes != null ? `<div>Cache Size: <b>${bytes(doData.cache_size_bytes)}</b></div><div>Uploaded to Peers: <b class="${doData.bytes_uploaded_to_peers>1024*1024*1024?'review':'safe'}">${bytes(doData.bytes_uploaded_to_peers||0)}</b></div><div class="small" style="margin-top:2px">Mode: ${esc(doData.download_mode||'Default')}</div>` : 'Windows Update peer distribution cache and upload bandwidth telemetry.'}
          </div>
          <div class="recipe-box">
            <span class="recipe-code">Delete-DeliveryOptimizationCache</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Delete-DeliveryOptimizationCache')">Copy</button>
          </div>
        </div>
        <div class="hub-card">
          <div class="hub-card-title">💥 Windows Crash Dumps &amp; WER</div>
          <div class="hub-card-desc">
            ${dumpsData.total_dumps_count != null ? `<div>Total Crash Dumps: <b>${dumpsData.total_dumps_count}</b></div><div>Accumulated Size: <b class="${dumpsData.total_size_bytes>500*1024*1024?'review':'safe'}">${bytes(dumpsData.total_size_bytes||0)}</b></div>` : 'Audit memory dumps, minidumps, and Windows Error Reporting crash traces.'}
          </div>
          <div class="recipe-box">
            <span class="recipe-code">Get-ChildItem -Path '$env:LOCALAPPDATA\\CrashDumps', '$env:SystemRoot\\Minidump' -Filter *.dmp -ErrorAction SilentlyContinue</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Get-ChildItem -Path \\'$env:LOCALAPPDATA\\\\CrashDumps\\', \\'$env:SystemRoot\\\\Minidump\\' -Filter *.dmp -ErrorAction SilentlyContinue')">Copy</button>
          </div>
        </div>
        <div class="hub-card">
          <div class="hub-card-title">🗑️ Recycle Bin Depth (${esc(rbData.drive||'C:')})</div>
          <div class="hub-card-desc">
            ${rbData.item_count != null ? `<div>Deleted Items: <b>${rbData.item_count}</b></div><div>Volume Allocated: <b class="${rbData.total_size_bytes>500*1024*1024?'review':'safe'}">${bytes(rbData.total_size_bytes||0)}</b></div>` : 'Query exact items and allocated bytes inside $Recycle.Bin.'}
          </div>
          <div class="recipe-box">
            <span class="recipe-code">${esc(rbData.inspect_recipe || "Get-ChildItem -Path 'C:\\$Recycle.Bin' -Force -Recurse | Measure-Object -Property Length -Sum")}</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, '${esc(rbData.inspect_recipe || "Get-ChildItem -Path 'C:\\$Recycle.Bin' -Force -Recurse | Measure-Object -Property Length -Sum").replace(/'/g, "\\'")}')">Copy</button>
          </div>
        </div>
      </div>
    </div>
  `;
}

function protectionHub(){
  let defColl = getCollector('defender_status');
  let privColl = getCollector('privacy_consent_store');
  let browserColl = getCollector('browser_privacy_footprints');
  let trustRows = REPORT.binary_trust || [];
  let unsignedCount = trustRows.filter(x => String(x.signature_status||'').toLowerCase() !== 'valid').length;
  
  let defStatus = (defColl && defColl.ok && defColl.data?.Status) || {};
  let defThreats = (defColl && defColl.ok && defColl.data?.Threats) || [];
  let rtEnabled = defStatus.RealTimeProtectionEnabled;
  let sigAge = defStatus.AntivirusSignatureAge;
  let engVer = defStatus.ProductVersion || defStatus.EngineVersion || 'Windows Defender';

  let privData = (privColl && privColl.ok && privColl.data) || {};
  let webcamApps = privData.webcam || [];
  let micApps = privData.microphone || [];
  let locApps = privData.location || [];
  let totalPerms = webcamApps.length + micApps.length + locApps.length;

  let browsers = (browserColl && browserColl.ok && browserColl.data) || [];

  let extColl = getCollector('browser_extensions');
  let extList = (extColl && extColl.ok && Array.isArray(extColl.data)) ? extColl.data : [];
  let highRiskExts = extList.filter(x => x.risk_level === 'high');

  let persistColl = getCollector('extended_persistence');
  let persistList = (persistColl && persistColl.ok && Array.isArray(persistColl.data)) ? persistColl.data : [];

  let adsColl = getCollector('alternate_data_streams');
  let adsData = (adsColl && adsColl.ok && adsColl.data) || {};
  let totalStreams = adsData.total_streams || 0;

  return `
    <div class="hub-hero">
      <div class="hub-orb" style="background:linear-gradient(135deg,#884155,#98425a)"><svg viewBox="0 0 24 24" width="34" height="34"><use href="#cmm-ico-protection"/></svg></div>
      <div>
        <h2>Security &amp; Privacy Protection</h2>
        <p>Windows security posture audit: Microsoft Defender real-time protection, signature currency, hardware privacy permissions (ConsentStore), browser footprints, and Authenticode binary trust.</p>
      </div>
      <div class="hub-metrics">
        <div>
          <span class="hub-metric-val ${rtEnabled === false ? 'review' : 'safe'}">${rtEnabled === false ? 'Disabled' : (defColl ? 'Active' : 'N/A')}</span>
          <span class="hub-metric-lbl">Defender RT Protection</span>
        </div>
        <div>
          <span class="hub-metric-val">${totalPerms}</span>
          <span class="hub-metric-lbl">Active Permissions</span>
        </div>
        <div>
          <span class="hub-metric-val ${unsignedCount > 0 ? 'review' : 'safe'}">${unsignedCount}</span>
          <span class="hub-metric-lbl">Unsigned Binaries</span>
        </div>
      </div>
    </div>

    <!-- Defender Health Card -->
    <div style="margin-top:20px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Microsoft Defender Antivirus Status</h3>
        <span class="small">Read via Get-MpComputerStatus</span>
      </div>
      <div class="hub-card-grid">
        <div class="hub-card">
          <div class="hub-card-title">🛡 Real-Time &amp; Antivirus Protection</div>
          <div class="hub-card-desc">
            <div>Antivirus Enabled: <b>${defStatus.AntivirusEnabled ?? 'Yes'}</b></div>
            <div>Real-Time Protection: <b class="${rtEnabled === false ? 'review' : 'safe'}">${rtEnabled === false ? 'Disabled (Attention!)' : 'Enabled'}</b></div>
            <div>Behavior Monitor: <b>${defStatus.BehaviorMonitorEnabled ?? 'Enabled'}</b></div>
            <div>Tamper Protection: <b>${defStatus.TamperProtection ?? 'Active'}</b></div>
          </div>
          <div class="recipe-box">
            <span class="recipe-code">Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, AntivirusSignatureAge</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, AntivirusSignatureAge')">Copy</button>
          </div>
        </div>

        <div class="hub-card">
          <div class="hub-card-title">📅 Antivirus Definitions &amp; Engine</div>
          <div class="hub-card-desc">
            <div>Engine Version: <b>${esc(engVer)}</b></div>
            <div>Signatures Age: <b class="${(sigAge > 7) ? 'review' : 'safe'}">${sigAge != null ? sigAge + ' day(s) old' : 'Current'}</b></div>
            <div>Last Updated: <b>${esc(defStatus.AntivirusSignatureLastUpdated || 'Recent')}</b></div>
          </div>
          <div class="recipe-box">
            <span class="recipe-code">Update-MpSignature</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Update-MpSignature')">Copy</button>
          </div>
        </div>

        <div class="hub-card">
          <div class="hub-card-title">⚠️ Threat Detection Log</div>
          <div class="hub-card-desc">
            ${defThreats.length > 0 ? defThreats.map(t => `<div>• <b>${esc(t.ThreatName || 'Threat')}</b> <span class="small">(${esc(t.InitialDetectionTime||'')})</span></div>`).join('') : '<span class="safe">No active threat detections logged.</span>'}
          </div>
          <div class="recipe-box">
            <span class="recipe-code">Get-MpThreatDetection | Select-Object ThreatName, InitialDetectionTime, ThreatStatusID</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Get-MpThreatDetection | Select-Object ThreatName, InitialDetectionTime, ThreatStatusID')">Copy</button>
          </div>
        </div>
      </div>
    </div>

    <!-- Hardware Privacy ConsentStore -->
    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Hardware Privacy Permissions (ConsentStore)</h3>
        <span class="small">Desktop &amp; Packaged apps granted hardware sensors</span>
      </div>
      <div class="hub-card-grid">
        <div class="hub-card">
          <div class="hub-card-title">📷 Webcam Access (${webcamApps.length} apps)</div>
          <div class="hub-card-desc">Apps granted access to your video camera:</div>
          <div class="perm-list">
            ${webcamApps.length ? webcamApps.map(a => `<span class="perm-badge">📷 ${esc(a.name.split('/').pop())} <small>(${esc(a.scope)})</small></span>`).join('') : '<span class="small">No third-party camera grants detected.</span>'}
          </div>
        </div>

        <div class="hub-card">
          <div class="hub-card-title">🎙 Microphone Access (${micApps.length} apps)</div>
          <div class="hub-card-desc">Apps granted access to your audio microphone:</div>
          <div class="perm-list">
            ${micApps.length ? micApps.map(a => `<span class="perm-badge">🎙 ${esc(a.name.split('/').pop())} <small>(${esc(a.scope)})</small></span>`).join('') : '<span class="small">No third-party microphone grants detected.</span>'}
          </div>
        </div>

        <div class="hub-card">
          <div class="hub-card-title">📍 Location Access (${locApps.length} apps)</div>
          <div class="hub-card-desc">Apps granted access to device geolocation:</div>
          <div class="perm-list">
            ${locApps.length ? locApps.map(a => `<span class="perm-badge">📍 ${esc(a.name.split('/').pop())} <small>(${esc(a.scope)})</small></span>`).join('') : '<span class="small">No third-party location grants detected.</span>'}
          </div>
        </div>
      </div>
      <div class="recipe-box" style="margin-top:10px">
        <span class="recipe-code">Get-ChildItem "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore" -Recurse</span>
        <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Get-ChildItem \\'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\' -Recurse')">Copy</button>
      </div>
    </div>

    <!-- Browser Privacy Footprints -->
    ${browsers.length ? `
    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Browser Privacy Profile Footprints</h3>
        <span class="small">Local history, cookies, and SQLite databases</span>
      </div>
      <div class="hub-card-grid">
        ${browsers.map(b => `
          <div class="hub-card">
            <div class="hub-card-title">🌐 ${esc(b.browser)}</div>
            <div class="hub-card-desc">
              <div>Total profile data: <b>${bytes(b.total_bytes)}</b></div>
              <div class="small" style="margin-top:4px">
                ${Object.entries(b.data_files||{}).map(([k,v]) => `${esc(k)}: ${bytes(v)}`).join(' · ')}
              </div>
            </div>
            <div class="recipe-box">
              <span class="recipe-code">Get-Item "${esc(b.profile_path)}"</span>
              <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Get-Item \\'${esc(b.profile_path).replace(/'/g, "''")}\\'')">Copy</button>
            </div>
          </div>
        `).join('')}
      </div>
    </div>` : ''}

    <!-- Binary Trust Summary -->
    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Authenticode Binary Trust</h3>
        <button type="button" class="secondary" style="font-size:11px" onclick="switchTab('trust')">View full trust table (${trustRows.length})</button>
      </div>
      ${simpleTable(trustRows.slice(0, 8), [
        ['Status', x => `<b class="${String(x.signature_status||'').toLowerCase()==='valid'?'safe':'review'}">${esc(x.signature_status||'Unknown')}</b>`],
        ['Binary / Signer', x => `<b>${esc(x.signer_subject||'Unsigned')}</b><div class="small mono">${esc(x.path)}</div>`],
        ['Sources', x => esc((x.source_kinds||[]).join(', '))]
      ])}
    </div>

    <!-- Browser Extensions Privacy & Security -->
    ${extList.length ? `
    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Browser Extensions Privacy &amp; Permissions</h3>
        <span class="small">${extList.length} extensions audited (${highRiskExts.length} elevated)</span>
      </div>
      ${simpleTable(extList.slice(0, 8), [
        ['Risk', x => `<b class="${x.risk_level === 'high' ? 'review' : 'safe'}">${esc(x.risk_level.toUpperCase())}</b>`],
        ['Extension', x => `<b>${esc(x.name)}</b> <span class="small">(v${esc(x.version)})</span><div class="small">${esc(x.browser)} · ${esc(x.profile)}</div>`],
        ['Key Permissions', x => `<div class="small mono">${esc((x.permissions||[]).slice(0, 5).join(', ')||'none')}</div>`]
      ])}
    </div>` : ''}

    <!-- Extended Persistence (Shell ContextMenuHandlers, AppInit, Winlogon) -->
    ${persistList.length ? `
    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Extended Autoruns &amp; Shell Extensions</h3>
        <span class="small">${persistList.length} persistence entries audited</span>
      </div>
      ${simpleTable(persistList.slice(0, 8), [
        ['Type', x => `<b>${esc(x.category)}</b>`],
        ['Handler Name', x => `<b>${esc(x.name)}</b><div class="small mono">${esc(x.target_path||x.clsid||'')}</div>`],
        ['Security Check', x => x.is_user_writable ? '<b class="review">User-Writable Path</b>' : (x.target_exists === false ? '<b class="review">Missing Target</b>' : '<b class="safe">System Protected</b>')]
      ])}
    </div>` : ''}

    <!-- Alternate Data Streams (ADS) -->
    ${totalStreams > 0 ? `
    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Alternate Data Streams (ADS)</h3>
        <span class="small">${totalStreams} streams detected (${adsData.zone_identifier_streams || 0} Zone.Identifier download markers)</span>
      </div>
      ${simpleTable((adsData.streams || []).slice(0, 6), [
        ['File', x => `<b>${esc(x.file_name)}</b><div class="small mono">${esc(x.file_path)}</div>`],
        ['Stream', x => `<span class="mono">${esc(x.stream_name)}</span>`],
        ['Size', x => bytes(x.size_bytes)],
        ['Type', x => x.is_zone_identifier ? '<span class="safe">Mark of the Web (Zone.Identifier)</span>' : '<span class="review">Hidden NTFS Data Stream</span>']
      ])}
    </div>` : ''}
  `;
}

function performanceHub(){
  let memColl = getCollector('system_memory_status');
  let mem = (memColl && memColl.ok && memColl.data) || {};
  let hiberColl = getCollector('hibernation_pagefile_intelligence');
  let hiberData = (hiberColl && hiberColl.ok && hiberColl.data) || {};
  let batColl = getCollector('battery_power_health');
  let batData = (batColl && batColl.ok && batColl.data) || {};
  let netColl = getCollector('network_adapters_telemetry');
  let netData = (netColl && netColl.ok && netColl.data) || {};
  let totalPhys = mem.total_physical_bytes || 0;
  let availPhys = mem.available_physical_bytes || 0;
  let usedPhys = mem.used_physical_bytes || (totalPhys - availPhys);
  let loadPct = mem.memory_load_pct != null ? mem.memory_load_pct : (totalPhys ? Math.round(usedPhys / totalPhys * 100) : 0);
  let totalPage = mem.total_pagefile_bytes || 0;
  let availPage = mem.available_pagefile_bytes || 0;
  let usedPage = totalPage - availPage;

  let procs = [...(REPORT.processes || [])].sort((a,b) => (b.working_set_bytes||0) - (a.working_set_bytes||0));
  let topProcs = procs.slice(0, 10);
  let startupItems = REPORT.startup || [];

  return `
    <div class="hub-hero">
      <div class="hub-orb" style="background:linear-gradient(135deg,#fbbf24,#ef4444)"><svg viewBox="0 0 24 24" width="34" height="34"><use href="#cmm-ico-performance"/></svg></div>
      <div>
        <h2>System Performance &amp; Speed</h2>
        <p>Monitor physical RAM pressure, working set distribution across running processes, boot persistence overhead, and run standard Microsoft maintenance recipes.</p>
      </div>
      <div class="hub-metrics">
        <div>
          <span class="hub-metric-val ${loadPct >= 85 ? 'review' : 'safe'}">${loadPct}%</span>
          <span class="hub-metric-lbl">RAM Load</span>
        </div>
        <div>
          <span class="hub-metric-val">${bytes(availPhys)}</span>
          <span class="hub-metric-lbl">Available RAM</span>
        </div>
        <div>
          <span class="hub-metric-val">${startupItems.length}</span>
          <span class="hub-metric-lbl">Startup Items</span>
        </div>
      </div>
    </div>

    <!-- RAM Usage Bar -->
    <div class="chart" style="margin-top:20px">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px">
        <h3 style="margin:0">Memory Allocation &amp; Pressure (Win32 GlobalMemoryStatusEx)</h3>
        <button type="button" class="primary" style="font-size:12px;padding:6px 14px" id="btnPurgeRam" onclick="runMaintenanceTask('purge_ram')">⚡ Free Up Idle RAM</button>
      </div>
      <div><b>${bytes(usedPhys)}</b> physical RAM used of <b>${bytes(totalPhys)}</b> · <span class="safe">${bytes(availPhys)} free</span></div>
      <div class="diskbar" style="margin:10px 0"><i style="width:${loadPct}%;background:${loadPct>=85?'var(--bad)':loadPct>=70?'var(--warn)':'var(--primary)'}"></i></div>
      ${totalPage > 0 ? `<div class="small" style="margin-top:4px">Committed Pagefile: <b>${bytes(usedPage)}</b> of <b>${bytes(totalPage)}</b> (${bytes(availPage)} free)</div>` : ''}
    </div>

    <!-- Windows Hibernation & Pagefile Sizing Intelligence (Dism++ style) -->
    <div class="chart" style="margin-top:20px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
        <h3 style="margin:0;font-size:15px;font-weight:750">Windows Hibernation &amp; Pagefile Sizing (Dism++ Intelligence)</h3>
        <span class="small mono">${esc(hiberData.drive || 'C:')}</span>
      </div>
      <div class="grid" style="grid-template-columns:repeat(auto-fit, minmax(200px, 1fr));gap:12px;margin-top:10px">
        <div style="background:var(--card);padding:12px;border-radius:8px;border:1px solid var(--border)">
          <div class="small" style="font-weight:600">Hibernation File (hiberfil.sys)</div>
          <div style="font-size:18px;font-weight:750;margin-top:4px">${bytes(hiberData.hiberfil_bytes||0)}</div>
          <div class="small" style="margin-top:4px;color:var(--muted)">Mode: <b>${esc(hiberData.hiber_file_type||'unknown')}</b></div>
          ${hiberData.potential_reduced_savings_bytes > 0 ? `
            <div style="margin-top:8px">
              <span class="safe small" style="font-weight:700">Save ~${bytes(hiberData.potential_reduced_savings_bytes)} in Reduced Mode</span>
              <div class="recipe-box" style="margin-top:6px">
                <span class="recipe-code">powercfg /hibernate /type reduced</span>
                <button type="button" class="secondary" style="font-size:10px;padding:2px 6px" onclick="copyPath(this, 'powercfg /hibernate /type reduced')">Copy</button>
              </div>
            </div>
          ` : ''}
        </div>
        <div style="background:var(--card);padding:12px;border-radius:8px;border:1px solid var(--border)">
          <div class="small" style="font-weight:600">Virtual Memory Pagefile (pagefile.sys)</div>
          <div style="font-size:18px;font-weight:750;margin-top:4px">${bytes(hiberData.pagefile_bytes||0)}</div>
          <div class="small" style="margin-top:4px;color:var(--muted)">Committed swap backing store</div>
        </div>
        <div style="background:var(--card);padding:12px;border-radius:8px;border:1px solid var(--border)">
          <div class="small" style="font-weight:600">App Suspend Swap (swapfile.sys)</div>
          <div style="font-size:18px;font-weight:750;margin-top:4px">${bytes(hiberData.swapfile_bytes||0)}</div>
          <div class="small" style="margin-top:4px;color:var(--muted)">Windows UWP / Modern App suspend</div>
        </div>
      </div>
    </div>

    <!-- Battery & Power Health (Stacer / Glances style) -->
    ${batData.is_battery_present ? `
      <div class="chart" style="margin-top:20px">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
          <h3 style="margin:0;font-size:15px;font-weight:750">Battery &amp; Power Health</h3>
          <span class="badge ${batData.wear_level_percent && batData.wear_level_percent > 30 ? 'review' : 'safe'}">Wear: ${batData.wear_level_percent != null ? batData.wear_level_percent + '%' : 'Good'}</span>
        </div>
        <div style="display:flex;gap:20px;align-items:center;flex-wrap:wrap">
          <div><b>Charge:</b> ${batData.charge_percent != null ? batData.charge_percent + '%' : 'Unknown'} (${esc(batData.status || 'Active')})</div>
          ${batData.design_capacity_mwh ? `<div><b>Design:</b> ${batData.design_capacity_mwh} mWh · <b>Full:</b> ${batData.full_charge_capacity_mwh} mWh</div>` : ''}
          ${batData.estimated_runtime_minutes ? `<div><b>Est. Runtime:</b> ${batData.estimated_runtime_minutes} mins</div>` : ''}
          <div class="recipe-box" style="margin:0;margin-left:auto">
            <span class="recipe-code">powercfg /batteryreport</span>
            <button type="button" class="secondary" style="font-size:10px;padding:2px 6px" onclick="copyPath(this, 'powercfg /batteryreport /output $HOME\\\\battery-report.html')">Generate Report</button>
          </div>
        </div>
      </div>
    ` : ''}

    <!-- Active Network Adapters Telemetry (Glances style) -->
    ${netData.adapters && netData.adapters.length ? `
      <div class="chart" style="margin-top:20px">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
          <h3 style="margin:0;font-size:15px;font-weight:750">Active Network Adapters &amp; Telemetry</h3>
          <span class="small">${netData.active_adapters_count} active of ${netData.total_adapters_count}</span>
        </div>
        <div style="display:flex;gap:12px;flex-wrap:wrap;margin-top:8px">
          ${netData.adapters.map(a => `
            <div style="background:var(--card);padding:10px 14px;border-radius:8px;border:1px solid var(--border);min-width:180px">
              <div style="display:flex;align-items:center;gap:6px">
                <span class="${a.is_up ? 'safe' : 'small'}">●</span>
                <b>${esc(a.name)}</b>
              </div>
              <div class="small mono" style="margin-top:4px">${esc(a.link_speed || '0 bps')} · ${esc(a.status)}</div>
              <div class="small" style="color:var(--muted);margin-top:2px">${esc(a.description || '')}</div>
            </div>
          `).join('')}
        </div>
      </div>
    ` : ''}

    <!-- Top Processes by Working Set -->
    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Top Memory-Consuming Processes</h3>
        <button type="button" class="secondary" style="font-size:11px" onclick="switchTab('processes')">All processes (${procs.length})</button>
      </div>
      ${simpleTable(topProcs, [
        ['Working Set', x => `<b>${bytes(x.working_set_bytes)}</b>`],
        ['PID', x => esc(x.pid)],
        ['Process Name', x => `<b>${esc(x.name)}</b><div class="small">${esc(x.owner||'')}</div>`],
        ['Executable Path', x => esc(x.executable_path), 'pathcell']
      ])}
    </div>

    <!-- Windows Debloat & Privacy Hub (ReviOS / WinUtil Intelligence) -->
    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <div>
          <h3 style="margin:0;font-size:16px;font-weight:750">Windows Debloat &amp; Privacy (ReviOS / WinUtil Intelligence)</h3>
          <span class="small">1-click safe registry optimization with automatic .reg rollback points</span>
        </div>
        <button type="button" class="secondary" style="font-size:11px" onclick="loadDebloatTweaks(true)">↻ Refresh Status</button>
      </div>
      <div id="debloatContainer" class="hub-card-grid">
        <div style="grid-column:1/-1;padding:16px;text-align:center;color:var(--text-dim)">Loading debloat intelligence...</div>
      </div>
    </div>

    <!-- Maintenance Recipes Grid (8 items) -->
    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Windows Speed &amp; Maintenance Recipes</h3>
        <span class="small">Safe, standard Windows PowerShell administrative routines</span>
      </div>
      <div class="hub-card-grid">
        <div class="hub-card">
          <div class="hub-card-title">🌐 Flush DNS Client Cache</div>
          <div class="hub-card-desc">Resolves host connection stalls and stale local DNS lookups.</div>
          <div style="display:flex;gap:8px;align-items:center;margin-top:8px">
            <button type="button" class="primary" style="font-size:11px;padding:4px 10px" onclick="runMaintenanceTask('flush_dns')">⚡ Flush DNS Now</button>
            <div class="recipe-box" style="margin:0;flex:1">
              <span class="recipe-code">Clear-DnsClientCache</span>
              <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Clear-DnsClientCache')">Copy</button>
            </div>
          </div>
        </div>

        <div class="hub-card">
          <div class="hub-card-title">⚡ Optimize &amp; TRIM Solid State Drive</div>
          <div class="hub-card-desc">Sends TRIM commands to SSD to maintain high write speeds.</div>
          <div class="recipe-box">
            <span class="recipe-code">Optimize-Volume -DriveLetter C -Defrag -Verbose</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Optimize-Volume -DriveLetter C -Defrag -Verbose')">Copy</button>
          </div>
        </div>

        <div class="hub-card">
          <div class="hub-card-title">📦 Analyze Component Store (DISM)</div>
          <div class="hub-card-desc">Checks if superseded system files can be safely pruned.</div>
          <div class="recipe-box">
            <span class="recipe-code">dism.exe /Online /Cleanup-Image /AnalyzeComponentStore</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'dism.exe /Online /Cleanup-Image /AnalyzeComponentStore')">Copy</button>
          </div>
        </div>

        <div class="hub-card">
          <div class="hub-card-title">🛠 Repair Windows System Image (DISM)</div>
          <div class="hub-card-desc">Repairs corrupted Windows components from official Windows Update.</div>
          <div class="recipe-box">
            <span class="recipe-code">DISM.exe /Online /Cleanup-Image /RestoreHealth</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'DISM.exe /Online /Cleanup-Image /RestoreHealth')">Copy</button>
          </div>
        </div>

        <div class="hub-card">
          <div class="hub-card-title">🔍 System File Checker (SFC)</div>
          <div class="hub-card-desc">Scans integrity of all protected system files and repairs damaged ones.</div>
          <div class="recipe-box">
            <span class="recipe-code">sfc /scannow</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'sfc /scannow')">Copy</button>
          </div>
        </div>

        <div class="hub-card">
          <div class="hub-card-title">🧹 Audit WER Crash Dump Storage</div>
          <div class="hub-card-desc">Inspect storage consumed by accumulated user-mode application crash dumps.</div>
          <div class="recipe-box">
            <span class="recipe-code">Get-ChildItem -Path "$env:LOCALAPPDATA\\CrashDumps" -Recurse -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Get-ChildItem -Path \"$env:LOCALAPPDATA\\CrashDumps\" -Recurse -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum')">Copy</button>
          </div>
        </div>

        <div class="hub-card">
          <div class="hub-card-title">🚀 Delivery Optimization Status</div>
          <div class="hub-card-desc">Inspect peer delivery bandwidth and cache size.</div>
          <div class="recipe-box">
            <span class="recipe-code">Get-DeliveryOptimizationStatus</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Get-DeliveryOptimizationStatus')">Copy</button>
          </div>
        </div>

        <div class="hub-card">
          <div class="hub-card-title">🔎 Windows Search Indexer Status</div>
          <div class="hub-card-desc">Inspect Windows search catalog service status and startup mode.</div>
          <div class="recipe-box">
            <span class="recipe-code">Get-Service -Name WSearch | Select-Object Name, Status, StartType</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Get-Service -Name WSearch | Select-Object Name, Status, StartType')">Copy</button>
          </div>
        </div>

        <div class="hub-card">
          <div class="hub-card-title">⚡ Trim Process Working Sets (EmptyWorkingSet)</div>
          <div class="hub-card-desc">Signals Windows Memory Manager to trim working set pages into standby list, relieving active physical RAM.</div>
          <div class="recipe-box">
            <span class="recipe-code">[System.GC]::Collect(); [System.GC]::WaitForPendingFinalizers(); [System.Diagnostics.Process]::GetProcesses() | ForEach-Object { try { $_.MinWorkingSet = $_.MinWorkingSet } catch {} }</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, '[System.GC]::Collect(); [System.GC]::WaitForPendingFinalizers(); [System.Diagnostics.Process]::GetProcesses() | ForEach-Object { try { $_.MinWorkingSet = $_.MinWorkingSet } catch {} }')">Copy</button>
          </div>
        </div>
      </div>
    </div>
  `;
}

function applicationsHub(){
  let apps = REPORT.applications || [];
  let appCaches = (REPORT.findings || []).filter(f => f.category === 'Application caches');
  let appCacheBytes = appCaches.reduce((a, x) => a + (x.estimated_reclaimable_bytes || 0), 0);
  let orphColl = getCollector('orphaned_app_data');
  let orphList = (orphColl && orphColl.ok && Array.isArray(orphColl.data)) ? orphColl.data : [];
  let orphBytes = orphList.reduce((a, x) => a + (x.size_bytes || 0), 0);

  let wingetColl = getCollector('winget_catalog_correlation');
  let wingetData = (wingetColl && wingetColl.ok && wingetColl.data) || {};
  let wingetUpgrades = wingetData.upgrades || [];

  let extColl = getCollector('browser_extensions');
  let extList = (extColl && extColl.ok && Array.isArray(extColl.data)) ? extColl.data : [];

  return `
    <div class="hub-hero">
      <div class="hub-orb" style="background:linear-gradient(135deg,#ec4899,#bc96a1)"><svg viewBox="0 0 24 24" width="34" height="34"><use href="#cmm-ico-applications"/></svg></div>
      <div>
        <h2>Applications &amp; Leftovers Manager</h2>
        <p>Inspect installed software footprints, discover residual AppData folders left behind by uninstalled applications (Bulk Crap Uninstaller heuristics), and review silent uninstall recipes.</p>
      </div>
      <div class="hub-metrics">
        <div>
          <span class="hub-metric-val">${apps.length}</span>
          <span class="hub-metric-lbl">Installed Apps</span>
        </div>
        <div>
          <span class="hub-metric-val safe">${bytes(appCacheBytes)}</span>
          <span class="hub-metric-lbl">App Caches</span>
        </div>
        <div>
          <span class="hub-metric-val safe">${orphList.length}</span>
          <span class="hub-metric-lbl">Orphan Leftovers</span>
        </div>
        <div>
          <span class="hub-metric-val">${bytes(orphBytes)}</span>
          <span class="hub-metric-lbl">Leftover Bytes</span>
        </div>
      </div>
    </div>

    <!-- Orphaned AppData Leftovers Section -->
    <div style="margin-top:20px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Orphaned AppData Leftovers</h3>
        <span class="small">Folders found in AppData / ProgramData with no matching registered application</span>
      </div>
      ${orphList.length > 0 ? simpleTable(orphList, [
        ['Leftover Name', x => `<b>${esc(x.name)}</b><div class="small mono">${esc(x.location_env||'AppData')}</div>`],
        ['Size', x => `<b class="safe">${bytes(x.size_bytes)}</b>`],
        ['Path', x => esc(x.path), 'pathcell'],
        ['Inspect Recipe', x => `
          <div class="recipe-box" style="margin:0">
            <span class="recipe-code">Get-ChildItem -Path "${esc(x.path)}" -Recurse</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Get-ChildItem -Path \\'${esc(x.path).replace(/'/g, "''")}\\' -Recurse')">Copy</button>
          </div>
        `]
      ]) : '<div class="notice">No orphaned application directories detected in scanned AppData locations.</div>'}
    </div>

    <!-- Installed Applications with Quiet Uninstall Recipes -->
    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Installed Software &amp; Uninstall Commands</h3>
        <div style="display:flex;gap:8px">
          <button type="button" class="secondary" style="font-size:11px" onclick="navigatePage('manage')">Uninstall apps</button>
          <button type="button" class="secondary" style="font-size:11px" onclick="switchTab('ownership')">Application Footprints</button>
          <button type="button" class="secondary" style="font-size:11px" onclick="switchTab('apps')">Full Applications View</button>
        </div>
      </div>
      ${simpleTable(apps.slice(0, 15), [
        ['Application', x => `<b>${esc(x.name)}</b><div class="small">${esc(x.publisher||'')} · v${esc(x.version||'')}</div>`],
        ['Estimated Size', x => bytes(x.estimated_size_bytes)],
        ['Install Path', x => esc(x.install_location||'(Windows registry)'), 'pathcell'],
        ['Uninstall Recipe', x => `
          <div class="recipe-box" style="margin:0">
            <span class="recipe-code">winget uninstall --name "${esc(x.name)}"</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'winget uninstall --name \\'${esc(x.name).replace(/'/g, "''")}\\'')">Copy</button>
          </div>
        `]
      ])}
    </div>

    <!-- WinGet Upgrades Section -->
    ${wingetUpgrades.length > 0 ? `
    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">WinGet Application Updates Available (${wingetUpgrades.length})</h3>
        <span class="small">Correlated against Microsoft WinGet catalog</span>
      </div>
      ${simpleTable(wingetUpgrades.slice(0, 10), [
        ['Application', x => `<b>${esc(x.name)}</b><div class="small mono">${esc(x.id)}</div>`],
        ['Current', x => `v${esc(x.version)}`],
        ['Available', x => `<b class="safe">v${esc(x.available_version)}</b>`],
        ['Upgrade Recipe', x => `
          <div class="recipe-box" style="margin:0">
            <span class="recipe-code">winget upgrade --id "${esc(x.id)}"</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'winget upgrade --id \\'${esc(x.id).replace(/'/g, "''")}\\'')">Copy</button>
          </div>
        `]
      ])}
    </div>` : ''}

    <!-- Installed Browser Extensions & Add-ons -->
    ${extList.length > 0 ? `
    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Installed Browser Extensions &amp; Add-ons</h3>
        <span class="small">${extList.length} extensions audited across Chrome, Edge, Brave, and Firefox</span>
      </div>
      ${simpleTable(extList.slice(0, 12), [
        ['Extension', x => `<b>${esc(x.name)}</b> <span class="small">v${esc(x.version)}</span><div class="small">${esc(x.browser)} · ${esc(x.profile)}</div>`],
        ['Risk', x => `<b class="${x.risk_level==='high'?'review':x.risk_level==='medium'?'warn':'safe'}">${esc(x.risk_level.toUpperCase())}</b>`],
        ['Permissions', x => `<div class="small mono">${esc((x.permissions||[]).slice(0, 4).join(', ')||'none')}</div>`]
      ])}
    </div>` : ''}
  `;
}

function clutterHub(){
  let s = REPORT.stats || {};
  let dups = REPORT.duplicates || [];
  let dupBytes = dups.reduce((a, d) => a + (d.reclaimable_bytes || 0), 0);
  let files = REPORT.top_files || [];
  let dirs = (REPORT.top_directories || []).filter(x => x.path !== s.root).slice(0, 12);
  let maxDirSize = Math.max(...dirs.map(x => x.size_bytes || 0), 1);

  let nowSec = Date.now() / 1000;
  let archiveExts = new Set(['.zip', '.rar', '.7z', '.tar', '.gz', '.iso', '.vhd', '.vhdx', '.wim']);
  let mediaExts = new Set(['.mp4', '.mkv', '.mov', '.avi', '.mp3', '.wav', '.flac', '.png', '.jpg', '.jpeg']);
  
  let filteredFiles = files.filter(f => {
    let sz = f.size_bytes || 0;
    let ageDays = f.modified_ts ? (nowSec - f.modified_ts) / 86400 : 0;
    let ext = (f.extension || '').toLowerCase();
    if(clutterFilter === '1gb') return sz >= 1024 * 1024 * 1024;
    if(clutterFilter === '500mb') return sz >= 500 * 1024 * 1024 && sz < 1024 * 1024 * 1024;
    if(clutterFilter === '1yr') return ageDays >= 365;
    if(clutterFilter === '6mo') return ageDays >= 180;
    if(clutterFilter === 'archives') return archiveExts.has(ext);
    if(clutterFilter === 'media') return mediaExts.has(ext);
    return true;
  });

  return `
    <div class="hub-hero">
      <div class="hub-orb" style="background:linear-gradient(135deg,#bb919d,#b0818e)"><svg viewBox="0 0 24 24" width="34" height="34"><use href="#cmm-ico-clutter"/></svg></div>
      <div>
        <h2>My Clutter &amp; Space Lens</h2>
        <p>Interactive visual disk hierarchy (Space Lens), exact duplicate byte analysis, and large &amp; forgotten file inspector to quickly pinpoint and eliminate disk bloat.</p>
      </div>
      <div class="hub-metrics">
        <div>
          <span class="hub-metric-val safe">${bytes(dupBytes)}</span>
          <span class="hub-metric-lbl">Duplicate Waste</span>
        </div>
        <div>
          <span class="hub-metric-val">${dups.length}</span>
          <span class="hub-metric-lbl">Duplicate Sets</span>
        </div>
        <div>
          <span class="hub-metric-val">${files.length}</span>
          <span class="hub-metric-lbl">Large Files</span>
        </div>
      </div>
    </div>

    ${spaceLens()}

    <!-- Duplicate Summary Card -->
    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Exact Duplicate Files</h3>
        <button type="button" class="secondary" style="font-size:11px" onclick="switchTab('duplicates')">View all duplicate groups (${dups.length})</button>
      </div>
      <div class="notice">
        <b>${dups.length} duplicate sets</b> consuming <b>${bytes(dupBytes)}</b> of redundant disk space. Hardlink deduplication or manual cleanup can recover this storage.
      </div>
    </div>

    <!-- Large & Old Files Filter Bar and Table -->
    <div style="margin-top:24px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
        <h3 style="margin:0;font-size:16px;font-weight:750">Large &amp; Old Files Inspector</h3>
        <span class="small">${filteredFiles.length} file(s) matched filter</span>
      </div>
      <div class="filter-bar">
        <button type="button" class="filter-btn ${clutterFilter==='all'?'active':''}" onclick="setClutterFilter('all')">All Large Files</button>
        <button type="button" class="filter-btn ${clutterFilter==='1gb'?'active':''}" onclick="setClutterFilter('1gb')">&gt; 1 GB</button>
        <button type="button" class="filter-btn ${clutterFilter==='500mb'?'active':''}" onclick="setClutterFilter('500mb')">500 MB – 1 GB</button>
        <button type="button" class="filter-btn ${clutterFilter==='1yr'?'active':''}" onclick="setClutterFilter('1yr')">Older than 1 Year</button>
        <button type="button" class="filter-btn ${clutterFilter==='6mo'?'active':''}" onclick="setClutterFilter('6mo')">Older than 6 Months</button>
        <button type="button" class="filter-btn ${clutterFilter==='archives'?'active':''}" onclick="setClutterFilter('archives')">Archives &amp; ISOs</button>
        <button type="button" class="filter-btn ${clutterFilter==='media'?'active':''}" onclick="setClutterFilter('media')">Media &amp; Video</button>
      </div>
      ${simpleTable(filteredFiles.slice(0, 20), [
        ['Size', x => `<b>${bytes(x.size_bytes)}</b>`],
        ['Type', x => esc(x.extension || '(none)')],
        ['Age / Modified', x => x.modified_ts ? new Date(x.modified_ts * 1000).toLocaleDateString() : 'unknown'],
        ['Path', x => esc(x.path), 'pathcell'],
        ['Inspect', x => `
          <div class="recipe-box" style="margin:0">
            <span class="recipe-code">Get-Item "${esc(x.path)}"</span>
            <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, 'Get-Item \\'${esc(x.path).replace(/'/g, "''")}\\'')">Copy</button>
          </div>
        `]
      ])}
    </div>
  `;
}

let AI_RESULT = null;
let AI_RUNNING = false;
let AI_CATEGORY_FILTER = 'all';

const CLI_LIST = ['antigravity', 'ags', 'codex', 'gemini_cli', 'claude_cli', 'custom_cli'];
let DETECTED_CLIS = [];

function onAIProviderChange(val){
  if((localStorage.getItem('rs_ai_provider') || val) !== val){
    // A key, model or address belongs to one provider; never send it to another.
    ['ApiKey', 'Model', 'Endpoint'].forEach(field => ['#ai' + field + 'Input', '#ai' + field + 'InputPre'].forEach(id => { if($(id)) $(id).value = ''; }));
    ['rs_ai_key', 'rs_ai_model', 'rs_ai_endpoint'].forEach(key => localStorage.removeItem(key));
  }
  localStorage.setItem('rs_ai_provider', val);
  const isCli = CLI_LIST.includes(val);
  ['#aiKeyBox', '#aiKeyBoxPre'].forEach(id=>{
    let el = $(id);
    if(el) el.style.display = (val === 'heuristic' || val === 'ollama' || isCli) ? 'none' : '';
  });
  ['#aiEndpointBox', '#aiEndpointBoxPre'].forEach(id=>{
    let el = $(id);
    if(el) el.style.display = (val === 'heuristic' || isCli) ? 'none' : '';
  });
  ['#aiCliBox', '#aiCliBoxPre'].forEach(id=>{
    let el = $(id);
    if(el) el.style.display = isCli ? '' : 'none';
  });
  ['#aiCliArgsBox', '#aiCliArgsBoxPre'].forEach(id=>{
    let el = $(id);
    if(el) el.style.display = isCli ? '' : 'none';
  });
  ['#aiCliBanner', '#aiCliBannerPre'].forEach(id=>{
    let el = $(id);
    if(el) el.style.display = isCli ? '' : 'none';
  });
  ['#aiModelInput', '#aiModelInputPre'].forEach(id=>{
    let modelInput = $(id);
    if(modelInput && !modelInput.value){
      if(val === 'openai') modelInput.placeholder = 'gpt-6-luna';
      else if(val === 'anthropic') modelInput.placeholder = 'claude-opus-5-5';
      else if(val === 'gemini') modelInput.placeholder = 'gemini-flash-latest';
      else if(val === 'ollama') modelInput.placeholder = 'llama3:latest';
      else if(val === 'codex') modelInput.placeholder = 'default for Codex';
      else if(val === 'antigravity' || val === 'ags') modelInput.placeholder = 'default (Antigravity session)';
      else if(val === 'gemini_cli') modelInput.placeholder = 'default for Gemini CLI';
      else if(val === 'claude_cli') modelInput.placeholder = 'default for Claude Code';
      else if(val === 'custom_cli') modelInput.placeholder = 'default for CLI';
    }
  });
}

function selectAIProvider(val, path){
  ['#aiProviderSelect', '#aiProviderSelectPre'].forEach(id=>{
    let el = $(id);
    if(el) el.value = val;
  });
  if(path){
    ['#aiCliCommandInput', '#aiCliCommandInputPre'].forEach(id=>{
      let el = $(id);
      if(el) el.value = path;
    });
    try{ localStorage.setItem('rs_ai_cli_cmd', path); }catch(e){}
  }
  onAIProviderChange(val);
}

function renderDetectedCLIsHtml(){
  if(!DETECTED_CLIS || !DETECTED_CLIS.length){
    return '<span class="small" style="color:var(--muted)">Scanning for local AI CLI agents...</span>';
  }
  let available = DETECTED_CLIS.filter(c => c.available);
  if(!available.length){
    return '<span class="small" style="color:var(--muted)">No installed AI CLIs detected on PATH; offline heuristic engine and cloud API options ready.</span>';
  }
  return '<span style="font-size:11px;font-weight:750;color:var(--muted);align-self:center;margin-right:4px">Detected On This PC:</span>' +
    available.map(c => `
      <button type="button" class="chip safe" style="cursor:pointer;font-size:11px;padding:3px 8px" onclick="selectAIProvider('${c.id}', '${esc(c.path).replace(/\\/g, '\\\\')}')" title="${esc(c.path)} — click to select">
        ✓ ${esc(c.name)}
      </button>
    `).join('');
}

function renderDetectedCLIs(){
  let html = renderDetectedCLIsHtml();
  ['#aiDetectedClis', '#aiDetectedClisPre'].forEach(boxId=>{
    let container = $(boxId);
    if(container) container.innerHTML = html;
  });
}

async function loadDetectedCLIs(){
  try{
    let resp = await fetch('/api/ai-clis?token=' + encodeURIComponent(token));
    if(!resp.ok) return;
    let data = await resp.json();
    DETECTED_CLIS = data.clis || [];
    renderDetectedCLIs();
  }catch(e){}
}

function setAICategoryFilter(cat){
  AI_CATEGORY_FILTER = cat;
  render();
}

async function copySanitizedPrompt(btn){
  let oldText = btn.textContent;
  btn.textContent = '⏳ Preparing prompt...';
  try{
    let resp = await fetch('/api/ai-prompt?token=' + encodeURIComponent(token), {
      method: REPORT ? 'POST' : 'GET',
      headers: REPORT ? {'Content-Type': 'application/json'} : {},
      body: REPORT ? JSON.stringify({report: REPORT}) : undefined
    });
    if(!resp.ok) throw new Error('Failed to fetch prompt');
    let data = await resp.json();
    let promptText = data.prompt || '';
    if(navigator.clipboard && navigator.clipboard.writeText){
      await navigator.clipboard.writeText(promptText);
    }else{
      let ta = document.createElement('textarea');
      ta.value = promptText;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    btn.textContent = '✓ Copied to Clipboard!';
    setTimeout(() => btn.textContent = oldText, 2500);
  }catch(e){
    alert('Failed to copy prompt: ' + e.message);
    btn.textContent = oldText;
  }
}

async function runAIReview(){
  let provider = ($('#aiProviderSelect') && $('#aiProviderSelect').value) ||
                 ($('#aiProviderSelectPre') && $('#aiProviderSelectPre').value) ||
                 localStorage.getItem('rs_ai_provider') || 'heuristic';
  let apiKey = ($('#aiApiKeyInput') && $('#aiApiKeyInput').value.trim()) ||
               ($('#aiApiKeyInputPre') && $('#aiApiKeyInputPre').value.trim()) ||
               localStorage.getItem('rs_ai_key') || '';
  let model = ($('#aiModelInput') && $('#aiModelInput').value.trim()) ||
              ($('#aiModelInputPre') && $('#aiModelInputPre').value.trim()) ||
              localStorage.getItem('rs_ai_model') || '';
  let endpoint = ($('#aiEndpointInput') && $('#aiEndpointInput').value.trim()) ||
                 ($('#aiEndpointInputPre') && $('#aiEndpointInputPre').value.trim()) ||
                 localStorage.getItem('rs_ai_endpoint') || '';
  let cliCmd = ($('#aiCliCommandInput') && $('#aiCliCommandInput').value.trim()) ||
               ($('#aiCliCommandInputPre') && $('#aiCliCommandInputPre').value.trim()) ||
               localStorage.getItem('rs_ai_cli_cmd') || '';
  let cliArgs = ($('#aiCliArgsInput') && $('#aiCliArgsInput').value.trim()) ||
                ($('#aiCliArgsInputPre') && $('#aiCliArgsInputPre').value.trim()) ||
                localStorage.getItem('rs_ai_cli_args') || '';
  let redact = true;
  if($('#aiRedactToggle')) redact = $('#aiRedactToggle').checked;
  else if($('#aiRedactTogglePre')) redact = $('#aiRedactTogglePre').checked;

  try{
    localStorage.setItem('rs_ai_provider', provider);
    if(apiKey) localStorage.setItem('rs_ai_key', apiKey);
    if(model) localStorage.setItem('rs_ai_model', model);
    if(endpoint) localStorage.setItem('rs_ai_endpoint', endpoint);
    if(cliCmd) localStorage.setItem('rs_ai_cli_cmd', cliCmd);
    if(cliArgs) localStorage.setItem('rs_ai_cli_args', cliArgs);
  }catch(e){}

  if(!REPORT){
    alert('Please run a Smart Audit or load a saved report first before running AI review.');
    return;
  }

  AI_RUNNING = true;
  render();

  try{
    let resp = await fetch('/api/ai-review?token=' + encodeURIComponent(token), {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        provider: provider,
        api_key: apiKey,
        model: model,
        endpoint: endpoint,
        cli_command: cliCmd,
        cli_args: cliArgs,
        redact: redact,
        report: REPORT
      })
    });
    if(!resp.ok){
      let errText = await resp.text();
      throw new Error(errText || 'AI review request failed');
    }
    let res = await resp.json();
    if(!res.ok && res.error){
      alert('AI Advisor Notice: ' + res.error);
    }
    AI_RESULT = res;
  }catch(err){
    alert('AI Review error: ' + err.message);
  }finally{
    AI_RUNNING = false;
    render();
  }
}

function exportAIReviewMarkdown(){
  if(!AI_RESULT) return;
  let r = AI_RESULT;
  let md = '# ReconSpace AI Audit Advisor - Executive Review\n\n' +
    '**System Wellness Score:** `' + r.overall_score + '/100`  \n' +
    '**AI Engine:** `' + r.provider + '` (`' + r.model + '`)  \n' +
    '**Total Reclaimable Potential:** `' + bytes(r.total_potential_reclaim_bytes||0) + '`  \n\n' +
    '## Executive Summary\n\n> ' + r.summary_verdict + '\n\n';

  ['critical_actions', 'quick_wins', 'safety_warnings', 'explainers'].forEach(cat => {
    let items = r[cat] || [];
    if(!items.length) return;
    let title = cat === 'critical_actions' ? 'Critical Actions' : (cat === 'quick_wins' ? 'Quick Wins' : (cat === 'safety_warnings' ? 'Safety Warnings' : 'Explainers'));
    md += '## ' + title + '\n\n';
    items.forEach(item => {
      md += '### [' + item.id + '] ' + item.title + '\n';
      md += '- **Safety:** `' + item.safety_rating + '`' + (item.impact_reclaim_bytes ? ' | **Reclaim:** `' + bytes(item.impact_reclaim_bytes) + '`' : '') + '\n';
      md += '- **Summary:** ' + item.summary + '\n';
      if(item.technical_detail) md += '- **Technical Detail:** ' + item.technical_detail + '\n';
      if(item.suggested_action) md += '- **Action:**\n  ```powershell\n  ' + item.suggested_action + '\n  ```\n';
      md += '\n';
    });
  });

  let blob = new Blob([md], {type: 'text/markdown;charset=utf-8'});
  let url = URL.createObjectURL(blob);
  let a = document.createElement('a');
  a.href = url;
  a.download = 'reconspace-ai-review.md';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
}

function exportAIReviewJSON(){
  if(!AI_RESULT) return;
  let blob = new Blob([JSON.stringify(AI_RESULT, null, 2)], {type: 'application/json;charset=utf-8'});
  let url = URL.createObjectURL(blob);
  let a = document.createElement('a');
  a.href = url;
  a.download = 'reconspace-ai-review.json';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
}

function aiReviewView(){
  if(!REPORT){
    return getPreScanHub('ai');
  }

  let savedKey = localStorage.getItem('rs_ai_key') || '';
  let savedProvider = localStorage.getItem('rs_ai_provider') || 'heuristic';
  let savedModel = localStorage.getItem('rs_ai_model') || '';
  let savedEndpoint = localStorage.getItem('rs_ai_endpoint') || '';
  let savedCliCmd = localStorage.getItem('rs_ai_cli_cmd') || '';
  let savedCliArgs = localStorage.getItem('rs_ai_cli_args') || '';
  const isCli = ['antigravity','ags','codex','gemini_cli','claude_cli','custom_cli'].includes(savedProvider);

  let html = `
    <div class="hub-hero">
      <div class="hub-orb" style="background:linear-gradient(135deg,#764a57,#ae838f)">✦</div>
      <div>
        <h2>ReconSpace AI Audit Advisor</h2>
        <p>AI-powered Windows architecture &amp; security review. Triages telemetry, flags developer tooling invariants, detects bloat patterns, and provides verified PowerShell recipes.</p>
      </div>
    </div>

    <!-- Configuration Card -->
    <div class="panel" style="margin-top:20px;padding:20px">
      <h3 style="margin-top:0;font-size:16px;font-weight:750">AI Advisor Configuration</h3>
      <div id="aiDetectedClis" style="margin-bottom:14px;display:flex;gap:6px;flex-wrap:wrap">${renderDetectedCLIsHtml()}</div>
      <div class="grid" style="grid-template-columns:repeat(auto-fit, minmax(220px, 1fr));gap:14px;margin-top:14px">
        <div>
          <label style="display:block;font-size:12px;font-weight:600;margin-bottom:4px">AI Engine / Provider</label>
          <select id="aiProviderSelect" style="width:100%;padding:7px;border-radius:6px;background:var(--card);color:var(--fg);border:1px solid var(--border)" onchange="onAIProviderChange(this.value)">
            <option value="heuristic" ${savedProvider==='heuristic'?'selected':''}>Offline Heuristic Engine (No Key Required)</option>
            <optgroup label="Local CLI Agents (Zero Extra API Key)">
              <option value="antigravity" ${savedProvider==='antigravity'||savedProvider==='ags'?'selected':''}>✦ Antigravity / AGS CLI (Local Session)</option>
              <option value="codex" ${savedProvider==='codex'?'selected':''}>✦ OpenAI Codex CLI (Local Session)</option>
              <option value="gemini_cli" ${savedProvider==='gemini_cli'?'selected':''}>✦ Google Gemini CLI (Local Session)</option>
              <option value="claude_cli" ${savedProvider==='claude_cli'?'selected':''}>✦ Anthropic Claude CLI (Local Session)</option>
              <option value="custom_cli" ${savedProvider==='custom_cli'?'selected':''}>✦ Custom Agent CLI (Local Executable)</option>
            </optgroup>
            <optgroup label="Cloud API Providers (API Key Required)">
              <option value="openai" ${savedProvider==='openai'?'selected':''}>OpenAI / OpenRouter / Groq</option>
              <option value="anthropic" ${savedProvider==='anthropic'?'selected':''}>Anthropic Claude</option>
              <option value="gemini" ${savedProvider==='gemini'?'selected':''}>Google Gemini</option>
              <option value="ollama" ${savedProvider==='ollama'?'selected':''}>Ollama (Local LLM)</option>
            </optgroup>
          </select>
        </div>
        <div id="aiKeyBox" style="${savedProvider==='heuristic'||savedProvider==='ollama'||isCli?'display:none':''}">
          <label style="display:block;font-size:12px;font-weight:600;margin-bottom:4px">API Key (Saved locally)</label>
          <input type="password" id="aiApiKeyInput" value="${esc(savedKey)}" placeholder="sk-..." style="width:100%;padding:7px;border-radius:6px;background:var(--card);color:var(--fg);border:1px solid var(--border)" onchange="localStorage.setItem('rs_ai_key', this.value.trim())">
        </div>
        <div id="aiCliBox" style="${isCli?'':'display:none'}">
          <label style="display:block;font-size:12px;font-weight:600;margin-bottom:4px">CLI Executable / Path (Auto-detected if empty)</label>
          <input type="text" id="aiCliCommandInput" value="${esc(savedCliCmd)}" placeholder="Auto-detected or custom path" style="width:100%;padding:7px;border-radius:6px;background:var(--card);color:var(--fg);border:1px solid var(--border)" onchange="localStorage.setItem('rs_ai_cli_cmd', this.value.trim())">
        </div>
        <div id="aiCliArgsBox" style="${isCli?'':'display:none'}">
          <label style="display:block;font-size:12px;font-weight:600;margin-bottom:4px">CLI Extra Arguments (Optional)</label>
          <input type="text" id="aiCliArgsInput" value="${esc(savedCliArgs)}" placeholder="e.g. --profile fast" style="width:100%;padding:7px;border-radius:6px;background:var(--card);color:var(--fg);border:1px solid var(--border)" onchange="localStorage.setItem('rs_ai_cli_args', this.value.trim())">
        </div>
        <div id="aiModelBox">
          <label style="display:block;font-size:12px;font-weight:600;margin-bottom:4px">Model Override (Optional)</label>
          <input type="text" id="aiModelInput" value="${esc(savedModel)}" placeholder="Default for provider" style="width:100%;padding:7px;border-radius:6px;background:var(--card);color:var(--fg);border:1px solid var(--border)" onchange="localStorage.setItem('rs_ai_model', this.value.trim())">
        </div>
        <div id="aiEndpointBox" style="${savedProvider==='heuristic'||isCli?'display:none':''}">
          <label style="display:block;font-size:12px;font-weight:600;margin-bottom:4px">Custom Endpoint (Optional)</label>
          <input type="text" id="aiEndpointInput" value="${esc(savedEndpoint)}" placeholder="Default provider API URL" style="width:100%;padding:7px;border-radius:6px;background:var(--card);color:var(--fg);border:1px solid var(--border)" onchange="localStorage.setItem('rs_ai_endpoint', this.value.trim())">
        </div>
      </div>

      <div id="aiCliBanner" style="${isCli?'':'display:none'};margin-top:12px;padding:10px 14px;border-radius:8px;background:rgba(118,74,87,0.15);border:1px solid #764a57;font-size:12px;color:var(--fg)">
        <b>⚡ Zero-API-Key Local Agent Mode:</b> Runs directly through your local CLI agent without requiring an external paid API key or token.
      </div>

      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;margin-top:16px;padding-top:14px;border-top:1px solid var(--border)">
        <label style="display:flex;align-items:center;gap:8px;font-size:12px;cursor:pointer">
          <input type="checkbox" id="aiRedactToggle" checked>
          <span><b>Privacy Guard:</b> Sanitize usernames, hostnames, paths, and secrets before prompting</span>
        </label>
        <div style="display:flex;gap:10px;flex-wrap:wrap">
          <button type="button" class="secondary" onclick="copySanitizedPrompt(this)">Copy Sanitized Prompt for Web Chat</button>
          <button type="button" id="btnRunAI" class="primary" style="border:none" onclick="runAIReview()" ${AI_RUNNING?'disabled':''}>
            ${AI_RUNNING ? '⏳ Analyzing Telemetry...' : '✦ Run AI Audit Review'}
          </button>
        </div>
      </div>
    </div>
  `;

  if(AI_RUNNING){
    html += `
      <div class="panel" style="margin-top:20px;text-align:center;padding:40px">
        <div style="font-size:24px;margin-bottom:10px">✦</div>
        <h3>ReconSpace AI Advisor is Analyzing Your System...</h3>
        <p class="small">Correlating storage findings, Defender security posture, Win32 RAM loads, open-source intelligence metrics, and developer tooling invariants.</p>
      </div>
    `;
    return html;
  }

  if(!AI_RESULT){
    html += `
      <div class="panel" style="margin-top:20px;padding:30px;text-align:center">
        <p style="margin:0 0 10px 0;font-size:15px">Click <b>✦ Run AI Audit Review</b> above to generate evidence-based recommendations, quick wins, safety invariants, and architectural explainers.</p>
        <p class="small">The offline heuristic engine runs instantly without internet access or an API key.</p>
      </div>
    `;
    return html;
  }

  let res = AI_RESULT;
  let crit = res.critical_actions || [];
  let quick = res.quick_wins || [];
  let warns = res.safety_warnings || [];
  let expls = res.explainers || [];
  let all = res.recommendations || (crit.concat(quick, warns, expls));

  let displayed = all;
  if(AI_CATEGORY_FILTER === 'critical') displayed = crit;
  else if(AI_CATEGORY_FILTER === 'quick_wins') displayed = quick;
  else if(AI_CATEGORY_FILTER === 'safety') displayed = warns;
  else if(AI_CATEGORY_FILTER === 'explainers') displayed = expls;

  let scoreColor = res.overall_score >= 80 ? 'var(--good)' : (res.overall_score >= 60 ? 'var(--warn)' : 'var(--bad)');

  html += `
    <!-- Results Header / Wellness Score -->
    <div class="chart" style="margin-top:20px;display:flex;align-items:center;gap:24px;flex-wrap:wrap">
      <div style="text-align:center;min-width:110px">
        <div style="font-size:42px;font-weight:800;color:${scoreColor};line-height:1">${res.overall_score}</div>
        <div class="small" style="font-weight:700;text-transform:uppercase;letter-spacing:0.5px;margin-top:4px">Health Score</div>
      </div>
      <div style="flex:1;min-width:260px">
        <div style="display:flex;align-items:center;gap:10px;margin-bottom:6px">
          <span class="badge" style="background:#372c2f;color:#ba657d">Engine: ${esc(res.provider)} (${esc(res.model)})</span>
          <span class="badge safe">Est. Reclaim: ${bytes(res.total_potential_reclaim_bytes||0)}</span>
          ${res.sanitization_summary&&res.sanitization_summary.redacted ? '<span class="badge">🛡️ Redacted PII</span>' : ''}
        </div>
        <div style="font-size:14px;line-height:1.45;color:var(--fg)">${esc(res.summary_verdict)}</div>
      </div>
      <div style="display:flex;gap:8px">
        <button type="button" class="secondary" style="font-size:11px" onclick="exportAIReviewMarkdown()">Export .MD</button>
        <button type="button" class="secondary" style="font-size:11px" onclick="exportAIReviewJSON()">Export JSON</button>
      </div>
    </div>

    <!-- Category Filter Tabs -->
    <div style="display:flex;gap:8px;margin-top:20px;flex-wrap:wrap">
      <button type="button" class="secondary ${AI_CATEGORY_FILTER==='all'?'active':''}" style="${AI_CATEGORY_FILTER==='all'?'background:#fff;color:#2b1019;':''}" onclick="setAICategoryFilter('all')">All Recommendations (${all.length})</button>
      <button type="button" class="secondary ${AI_CATEGORY_FILTER==='critical'?'active':''}" style="${AI_CATEGORY_FILTER==='critical'?'background:#ef476f;color:#fff;':''}" onclick="setAICategoryFilter('critical')">Critical Actions (${crit.length})</button>
      <button type="button" class="secondary ${AI_CATEGORY_FILTER==='quick_wins'?'active':''}" style="${AI_CATEGORY_FILTER==='quick_wins'?'background:#2f9e5f;color:#fff;':''}" onclick="setAICategoryFilter('quick_wins')">Quick Wins (${quick.length})</button>
      <button type="button" class="secondary ${AI_CATEGORY_FILTER==='safety'?'active':''}" style="${AI_CATEGORY_FILTER==='safety'?'background:#834053;color:#fff;':''}" onclick="setAICategoryFilter('safety')">Safety Warnings (${warns.length})</button>
      <button type="button" class="secondary ${AI_CATEGORY_FILTER==='explainers'?'active':''}" style="${AI_CATEGORY_FILTER==='explainers'?'background:#764a57;color:#fff;':''}" onclick="setAICategoryFilter('explainers')">Explainers (${expls.length})</button>
    </div>

    <!-- Cards List -->
    <div style="margin-top:16px;display:flex;flex-direction:column;gap:14px">
      ${displayed.map(r => {
        let catBadge = r.category === 'critical_action'
          ? '<span style="background:#ef476f;color:#fff;padding:2px 8px;border-radius:4px;font-size:10px;font-weight:750">CRITICAL</span>'
          : (r.category === 'quick_win'
            ? '<span style="background:#2f9e5f;color:#fff;padding:2px 8px;border-radius:4px;font-size:10px;font-weight:750">QUICK WIN</span>'
            : (r.category === 'safety_warning'
              ? '<span style="background:#834053;color:#fff;padding:2px 8px;border-radius:4px;font-size:10px;font-weight:750">SAFETY WARNING</span>'
              : '<span style="background:#764a57;color:#fff;padding:2px 8px;border-radius:4px;font-size:10px;font-weight:750">EXPLAINER</span>'));

        let safetyBadge = r.safety_rating === 'do_not_touch'
          ? '<span class="review" style="font-size:11px">DO NOT TOUCH</span>'
          : (r.safety_rating === 'requires_manual_review'
            ? '<span class="review" style="font-size:11px">MANUAL REVIEW</span>'
            : '<span class="safe" style="font-size:11px">HIGH SAFETY</span>');

        return `
          <div class="panel" style="padding:16px 20px;border-left:4px solid ${r.category==='critical_action'?'#ef476f':(r.category==='quick_win'?'#9a425b':(r.category==='safety_warning'?'#834053':'#764a57'))}">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap">
              <div>
                <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px">
                  ${catBadge}
                  <span class="mono small" style="font-weight:700">${esc(r.id)}</span>
                  ${safetyBadge}
                  ${r.impact_reclaim_bytes > 0 ? `<span class="safe" style="font-weight:700;font-size:12px">+${bytes(r.impact_reclaim_bytes)}</span>` : ''}
                </div>
                <h4 style="margin:0 0 6px 0;font-size:16px;font-weight:750">${esc(r.title)}</h4>
              </div>
            </div>
            <div style="margin-top:6px;font-size:13px;line-height:1.45;color:var(--fg)">${esc(r.summary)}</div>
            ${r.technical_detail ? `<div class="small" style="margin-top:8px;color:var(--muted);line-height:1.4"><b>Technical Rationale:</b> ${esc(r.technical_detail)}</div>` : ''}
            ${r.suggested_action ? `
              <div class="recipe-box" style="margin-top:10px">
                <span class="recipe-code">${esc(r.suggested_action)}</span>
                <button type="button" class="secondary" style="font-size:11px;padding:3px 8px" onclick="copyPath(this, '${esc(r.suggested_action).replace(/'/g, "\\'")}')">Copy</button>
              </div>
            ` : ''}
            ${r.affected_paths && r.affected_paths.length ? `
              <div style="margin-top:10px;display:flex;gap:6px;flex-wrap:wrap">
                ${r.affected_paths.map(p => `<span class="badge mono" style="font-size:10px">${esc(p)}</span>`).join('')}
              </div>
            ` : ''}
          </div>
        `;
      }).join('')}
    </div>
  `;

  return html;
}

function render(){
  if(!REPORT)return;
  let v=currentView,h='';
  if(v==='overview')h=overview();
  else if(v==='cleanup_hub')h=cleanupHub();
  else if(v==='protection_hub')h=protectionHub();
  else if(v==='performance_hub')h=performanceHub();
  else if(v==='applications_hub')h=applicationsHub();
  else if(v==='clutter_hub')h=clutterHub();
  else if(v==='plan')h=actionPlan();
  else if(v==='ai_review')h=aiReviewView();
  else if(v==='findings')h=findings();
  else if(v==='dirs')h=simpleTable(REPORT.top_directories||[],[['Size',x=>bytes(x.size_bytes)],['Direct files',x=>bytes(x.direct_size_bytes)],['Path',x=>esc(x.path),'pathcell']]);
  else if(v==='files')h=simpleTable(REPORT.top_files||[],[['Logical',x=>bytes(x.size_bytes)],['Allocated',x=>x.allocated_bytes==null?'Unknown':bytes(x.allocated_bytes)],['Type',x=>esc(x.extension||'(none)')],['Modified',x=>x.modified_ts?new Date(x.modified_ts*1000).toLocaleString():''],['Links',x=>String(x.link_count||1)],['Path',x=>esc(x.path),'pathcell']]);
  else if(v==='duplicates')h=duplicates();
  else if(v==='tooling')h=tooling();
  else if(v==='apps')h=simpleTable(REPORT.applications||[],[['Size',x=>bytes(x.estimated_size_bytes)],['Application',x=>`<b>${esc(x.name)}</b><div class="small">${esc(x.publisher)} · ${esc(x.version)}</div>`],['Class',x=>esc(x.classification)],['Cache & Clean',x=>{const c=(REPORT.findings||[]).find(f=>f.category==='Application caches'&&(f.related_to||[]).some(r=>r.toLowerCase()===x.name.toLowerCase()));return c?`<button type="button" class="secondary" style="font-size:10px;padding:3px 8px" onclick="CareFlow.cleanAppCache('${esc(x.name)}','${esc(c.path)}')">🧹 Clear (${bytes(c.estimated_reclaimable_bytes)})</button>`:'<span class="small" style="color:var(--text-dim)">-</span>';}],['Install location',x=>esc(x.install_location),'pathcell']]);
  else if(v==='ownership')h=ownership();
  else if(v==='processes')h=processes();
  else if(v==='trust')h=trust();
  else if(v==='permissions')h=permissions();
  else if(v==='health')h=health();
  else if(v==='startup')h=simpleTable(REPORT.startup||[],[['Hint',x=>x.risk_hint?`<span class="review">REVIEW</span><div class="small">${esc(x.reason)}</div>`:'<span class="safe">No simple indicator</span>'],['Name',x=>`<b>${esc(x.name)}</b><div class="small">${esc(x.source)}</div>`],['Command',x=>esc(x.command),'pathcell']]);
  else if(v==='services')h=simpleTable(REPORT.services||[],[['Hint',x=>x.risk_hint?`<span class="review">REVIEW</span><div class="small">${esc(x.reason)}</div>`:'<span class="safe">No simple indicator</span>'],['State',x=>esc(x.state)],['Start',x=>esc(x.start_mode)],['Service',x=>`<b>${esc(x.display_name)}</b><div class="small">${esc(x.name)} · ${esc(x.start_name||'')}</div>`],['Binary/path',x=>esc(x.path_name),'pathcell']]);
  else if(v==='tasks')h=simpleTable(REPORT.scheduled_tasks||[],[['Hint',x=>x.risk_hint?`<span class="review">REVIEW</span><div class="small">${esc(x.reason)}</div>`:'<span class="safe">No simple indicator</span>'],['State',x=>esc(x.state)],['Task',x=>`<b>${esc(x.task_name)}</b><div class="small">${esc(x.task_path)} · ${esc(x.author)}${x.hidden?' · hidden':''}</div>`],['Actions',x=>esc((x.actions||[]).join(' | ')),'pathcell']]);
  else if(v==='system')h=collectors();
  else if(v==='compare')h=compareView();
  else if(v==='notes')h=(REPORT.notes||[]).map(n=>`<div class="notice" style="margin:8px 0">${esc(n)}</div>`).join('');
  
  let activeId=document.activeElement?document.activeElement.id:null;
  let selStart=document.activeElement?document.activeElement.selectionStart:null;
  let selEnd=document.activeElement?document.activeElement.selectionEnd:null;

  $('#view').innerHTML=h;
  if(v==='clutter_hub')bindSpaceLens();
  if(v==='performance_hub')loadDebloatTweaks();
  $$('#view .hub-orb').forEach(el=>{el.innerHTML=cmmIcon(currentPage==='cleanup'?'clean':currentPage,48);});

  if(v==='plan'){
    let planExport=$('#planExportInline');
    if(planExport)planExport.onclick=()=>$('#exportPlan').click();
  }

  if(v==='findings'){
    ['findQ','findDisp','findSort'].forEach(id=>{
      let e=$('#'+id);
      if(e){
        e.oninput=()=>render();
        e.onchange=()=>render();
      }
    });
    if(activeId){
      let el=$('#'+activeId);
      if(el){
        el.focus();
        if(selStart!==null&&el.setSelectionRange){
          el.setSelectionRange(selStart,selEnd);
        }
      }
    }
  }
}

async function poll(){
  let nextPollMs=2400;
  try{
    if(!token)throw new Error('This dashboard link has no local session token. Close it and launch ReconSpace again.');
    let r=await fetch('/api/status',{cache:'no-store',credentials:'omit',headers:{'X-ReconSpace-Token':token}});
    if(!r.ok)throw new Error(r.status===403?'The local session expired. Close this page and launch ReconSpace again.':`Dashboard status request failed (${r.status}).`);
    let s=await r.json();
    pollFailures=0;
    clearError('connection');

    // Pulse heartbeat
    let beat=$('#heartbeatDot');
    if(beat){
      beat.classList.add('beat');
      setTimeout(()=>beat.classList.remove('beat'),300);
      $('#heartbeatText').textContent=s.running?'Engine Active':'Engine Standby';
    }

    const running=s.running||scanSubmitting;
    $('#scan').disabled=running;
    $('#cancel').disabled=!s.running||s.progress?.phase==='cancelling';
    $('#cancelSpotlight').disabled=$('#cancel').disabled;
    if(scanRunning!==running){scanRunning=running;navigatePage(currentPage,false);}

    let p=s.progress||{},phase=p.phase||'idle';
    if(s.running)CareMotion.phaseArtwork(phase.includes('duplicate')?'clutter':phase.includes('trust')||phase.includes('permission')?'protection':phase.includes('process')?'performance':phase.includes('application')||phase.includes('startup')?'applications':phase.includes('filesystem')?'cleanup':'home');
    let stageIdx=getStageIndex(phase);
    updatePipelineStepper(stageIdx,s.running);

    let pct=calculateProgressPct(phase,p);
    $('#progressBar').style.width=pct+'%';
    $('#progressPct').textContent=pct+'%';
    $('#progress').setAttribute('aria-valuenow',String(pct));

    // Determine headline and detail
    let headline='Ready to audit',detail='',text=phase.replaceAll('_',' ');
    if(phase==='queued'){
      headline='Audit Queued';
      detail='Preparing environment and checking root permissions…';
    }else if(phase==='filesystem'){
      $('#slowDiskHint').classList.toggle('hidden',!p.slow_disk);
      headline=`Scanning Filesystem (${Number(p.files_seen||0).toLocaleString()} files traversed)`;
      detail=p.path||'Traversing directory tree…';
      text+=` — ${Number(p.files_seen).toLocaleString()} files, ${bytes(p.bytes_seen||0)} traversed — ${p.path||''}`;
    }else if(phase==='filesystem_done'){
      $('#slowDiskHint').classList.add('hidden');
      headline='Filesystem Traversal Complete';
      detail=`Discovered ${Number(p.files_seen||0).toLocaleString()} files (${bytes(p.bytes_seen||0)})`;
    }else if(phase==='duplicates'||phase==='duplicate_hashing'){
      if(p.stage){
        headline=`Duplicate Content Analysis (${p.stage})`;
        detail=`Hashing candidate: ${p.path||''}${p.size_bytes?` (${bytes(p.size_bytes)})`:''}`;
        text+=` (${p.stage}) — ${p.path||''}${p.size_bytes?` (${bytes(p.size_bytes)})`:''}`;
      }else{
        headline=`Duplicate Group Collation [${Number(p.done||0).toLocaleString()} / ${Number(p.total||0).toLocaleString()}]`;
        detail='Grouping candidate files by byte length and hardlink identity…';
        text+=` — ${Number(p.done||0).toLocaleString()} / ${Number(p.total||0).toLocaleString()} candidates`;
      }
    }else if(phase==='project_context'){
      headline='Discovering Project & Tooling Artifacts';
      detail='Classifying build outputs, node_modules, cache, and virtualenvs…';
    }else if(phase==='applications'){
      headline='Auditing Installed Applications';
      detail='Querying Windows Uninstall registry and AppX/MSIX packages…';
    }else if(phase==='startup'){
      headline='Auditing Windows Startup & Persistence';
      detail='Inspecting HKCU/HKLM Run keys and startup folder links…';
    }else if(phase==='windows_deep_inventory'){
      let itemStr=(p.item||'').replaceAll('_',' ');
      headline=`Windows Deep System Inventory [${p.done||0}/${p.total||41}]`;
      detail=p.detail||`Checking ${itemStr}…`;
      text=`windows deep inventory [${p.done||0}/${p.total||41}] — ${p.item||''}`;
    }else if(phase==='process_context'){
      headline='Active Process Context & Security Tokens';
      detail='Inspecting process memory footprints and query owner security accounts…';
    }else if(phase==='execution_metadata'){
      headline='Reading Execution Metadata';
      detail='Inspecting Windows Prefetch metadata timestamps…';
    }else if(phase==='rule_intelligence'){
      headline='Evaluating Heuristic Rule Packs';
      detail='Executing metadata-only pattern matching against discovered files…';
    }else if(phase==='classification'){
      headline='Normalizing Findings & Storage Health';
      detail='Ranking candidate sizes and safety ratings…';
    }else if(phase==='binary_trust'){
      headline=`Verifying Authenticode Signatures ${p.batch?`[Batch ${p.batch}/${p.total_batches}]`:''}`;
      detail=p.detail||'Checking digital signatures and catalog trust…';
      text=`binary trust ${p.batch?`[batch ${p.batch}/${p.total_batches}]`:''} — ${p.detail||''}`;
    }else if(phase==='ownership_permissions'){
      headline=`Auditing Security Permissions ${p.batch?`[Batch ${p.batch}/${p.total_batches}]`:''}`;
      detail=p.detail||'Evaluating folder ACL rules for broad write access…';
      text=`ownership permissions ${p.batch?`[batch ${p.batch}/${p.total_batches}]`:''} — ${p.detail||''}`;
    }else if(phase==='ownership_graph'){
      headline='Building Application Ownership Graph';
      detail='Correlating directories, data paths, active processes, and services…';
    }else if(phase==='done'){
      headline='Audit Completed Successfully';
      detail=`Identified ${Number(p.findings||0).toLocaleString()} findings. Results available below.`;
      text='Audit complete';
    }else if(phase==='cancelled'){
      headline='Audit Cancelled by User';
      detail='Audit was safely interrupted before modifying any state.';
      text='Audit cancelled';
    }else if(phase==='cancelling'){
      headline='Stopping safely after the current check…';
      detail='A Windows collector may need to finish or time out before the audit stops.';
      text='Cancelling audit…';
    }else if(phase==='failed'){
      headline='Audit Failed';
      detail=s.error||'An unexpected error occurred during execution.';
      text='Audit failed';
    }

    $('#status').textContent=text;
    $('#scanPhase').textContent=headline;
    $('#scanHeadline').textContent='A little care, in progress.';
    $('#activeDetailText').textContent=detail?`${headline} — ${detail}`:headline;

    // Status pill state
    let pill=$('#statusPill');
    let pillText=$('#statusBadgeText');
    pill.className='status-pill '+(s.running?'running':phase==='done'?'done':phase==='cancelled'?'cancelled':phase==='failed'?'failed':'idle');
    pillText.textContent=s.running?'Live Audit Running':phase==='done'?'Audit Completed':phase==='cancelled'?'Cancelled':phase==='failed'?'Failed':'Ready';

    // Reassurance note during process owner lookup
    let note=$('#reassuranceNote');
    if(phase==='process_context'){
      note.textContent='Process security-token queries can take 30–90 seconds or longer on service-heavy systems. Live timer confirms engine activity.';
      note.classList.remove('hidden');
    }else{
      note.classList.add('hidden');
    }

    // Log significant changes to activity feed
    if(phase!==lastKnownPhase){
      lastKnownPhase=phase;
      if(phase==='done'){
        logActivity(`Audit finished: ${Number(p.findings||0).toLocaleString()} findings generated`, 'success');
      }else if(phase==='cancelled'){
        logActivity(`Audit cancelled by user`, 'item');
      }else if(phase==='failed'){
        logActivity(`Audit failed: ${s.error}`, 'item');
      }else{
        logActivity(`Stage: ${headline}`, 'stage');
      }
    }else if(p.item&&p.done%5===0){
      logActivity(`  Collector [${p.done}/${p.total}]: ${p.item.replaceAll('_',' ')}`, 'item');
    }else if(p.batch){
      logActivity(`  Trust check batch ${p.batch}/${p.total_batches}`, 'item');
    }

    if(s.running){
      nextPollMs=800;
      $('#progress').classList.add('indeterminate');
      if(!timerInterval){
        timerInterval=setInterval(updateTimer,250);
      }
    }else{
      $('#progress').classList.remove('indeterminate');
      if(timerInterval){
        clearInterval(timerInterval);
        timerInterval=null;
      }
    }

    if(s.error)showError(s.error);

    if(phase==='cancelled'&&!REPORT&&!running)CareFlow.cancelled();
    if(phase==='failed'&&!REPORT&&!running)CareFlow.failed();
    if(s.has_report&&!REPORT&&!running){
      let reportResponse=await fetch('/api/report',{cache:'no-store',credentials:'omit',headers:{'X-ReconSpace-Token':token}});
      if(!reportResponse.ok)throw new Error(`Report request failed (${reportResponse.status}).`);
      REPORT=await reportResponse.json();
      $('#scanComposer').classList.remove('scanning-active');
      renderCareResults();
      renderMetrics();
      navigatePage(CareFlow.scanFinished(currentPage));
      if($('#autoAiReview') && $('#autoAiReview').checked){
        runAIReview();
      }
    }
  }catch(e){
    pollFailures++;
    if(pollFailures>=2){
      let detail=String(e?.message||'');
      let message=/failed to fetch|networkerror|load failed/i.test(detail)?'Cannot reach the local ReconSpace service. Close this page and launch ReconSpace again if the app was stopped.':(detail||'Cannot reach the local ReconSpace service.');
      showError(message,'connection');
      $('#status').textContent='Disconnected from local service';
      $('#scan').disabled=true;
      $('#cancel').disabled=true;
    }
  }
  setTimeout(poll,nextPollMs);
}

$('#scan').onclick=async()=>{
  CareFlow.scanStarted();
  if(scanRunning)return;
  let root=$('#root').value.trim().replace(/^["']|["']$/g,'').trim();
  if(!root){
    showError('Enter a local drive or folder to scan.');
    $('#root').focus();
    return;
  }
  REPORT=null;
  previousReport=null;
  $('#summary').classList.add('hidden');
  clearError();
  $('#scan').disabled=true;
  $('#status').textContent='Submitting audit…';
  $('#scanPhase').textContent='Preparing your audit…';
  $('#statusBadgeText').textContent='Preparing';
  $('#scanComposer').classList.add('scanning-active');
  scanRunning=true;
  scanSubmitting=true;
  navigatePage('home');
  scanStartTime=Date.now();
  activityEventsCount=0;
  $('#activityFeed').innerHTML='';
  logActivity(`Initiating audit on ${root} (${$('#profile').value} profile)...`, 'stage');
  
  let lines=id=>$(id).value.split(/\r?\n/).map(x=>x.trim().replace(/^["']|["']$/g,'').trim()).filter(Boolean);
  let body={
    root,
    profile:$('#profile').value,
    excluded_paths:lines('#exclude'),
    keep_paths:lines('#keep'),
    rule_pack_paths:lines('#rulePacks'),
    hash_stateful_files:$('#statefulHash').checked,
    signature_hashes:$('#signatureHashes').checked,
    skip_signatures:$('#noSignatures').checked,
    skip_permissions:$('#noPermissions').checked,
    skip_processes:$('#noProcesses').checked,
    skip_prefetch:$('#noPrefetch').checked
  };
  if($('#dupmin').value)body.duplicate_min_mb=Number($('#dupmin').value);
  try{
    let r=await fetch('/api/scan',{method:'POST',credentials:'omit',headers:{'Content-Type':'application/json','X-ReconSpace-Token':token},body:JSON.stringify(body)});
    if(!r.ok)throw new Error(await r.text());
    scanSubmitting=false;
    $('#status').textContent='Audit queued…';
    $('#cancel').disabled=false;
    $('#cancelSpotlight').disabled=false;
    logActivity('Audit received and queued by engine', 'item');
  }catch(e){
    scanSubmitting=false;
    showError(e.message||'Could not start the audit.');
    $('#status').textContent='Audit did not start';
    $('#scan').disabled=false;
    scanStartTime=null;
    scanRunning=false;
    $('#scanComposer').classList.remove('scanning-active');
    const failedDestination=CareFlow.scanFailed();
    navigatePage(REPORT?failedDestination:'settings');
  }
};

$('#cancel').onclick=async()=>{
  try{
    let r=await fetch('/api/cancel',{method:'POST',credentials:'omit',headers:{'X-ReconSpace-Token':token}});
    if(!r.ok)throw new Error(await r.text());
    $('#status').textContent='Cancelling audit…';
    $('#scanPhase').textContent='Stopping safely after the current check…';
    $('#cancelSpotlight').disabled=true;
    logActivity('Cancellation signal sent to engine...', 'stage');
  }catch(e){
    showError(e.message||'Could not cancel the audit.');
  }
};

function initTabs(){
  let tabs=[...$$('.tab')];
  let tablist=$('.tabs');
  let syncOrientation=()=>tablist.setAttribute('aria-orientation','horizontal');
  syncOrientation();
  addEventListener('resize',syncOrientation,{passive:true});
  tabs.forEach((button,index)=>{
    button.id=`audit-tab-${button.dataset.view}`;
    button.setAttribute('aria-controls','view');
    button.setAttribute('tabindex',index===0?'0':'-1');
    button.onclick=()=>switchTab(button.dataset.view);
    button.onkeydown=event=>{
      const visible=tabs.filter(t=>!t.classList.contains('hidden'));
      const position=visible.indexOf(button);
      let delta=event.key==='ArrowDown'||event.key==='ArrowRight'?1:event.key==='ArrowUp'||event.key==='ArrowLeft'?-1:0;
      let target=event.key==='Home'?0:event.key==='End'?visible.length-1:delta?(position+delta+visible.length)%visible.length:-1;
      if(target<0)return;
      event.preventDefault();
      switchTab(visible[target].dataset.view);
      visible[target].focus();
    };
  });
}

$$('button[data-page]').forEach(button=>button.addEventListener('click',()=>navigatePage(button.dataset.page,true,true)));
$$('.rail-item').forEach(button=>{const icon=button.querySelector('.rail-icon');if(icon)icon.innerHTML=cmmIcon(button.dataset.page,24);button.title=button.textContent.trim();});
$('#scanOrbitIcon').innerHTML=careArtwork('home');
$$('.care-tile').forEach((tile,index)=>{
  const page=['cleanup','protection','performance','applications','clutter','ai'][index];
  tile.setAttribute('role','button');tile.setAttribute('tabindex','0');
  tile.querySelector('.care-tile-icon').innerHTML=careArtwork(page);
  tile.onclick=()=>navigatePage(page);
  tile.onkeydown=event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();navigatePage(page);}};
});
addEventListener('popstate',()=>navigatePage(location.hash.slice(1)||'care',false));
// The first page appears directly; only later moves between pages are animated.
applyPage(location.hash.slice(1)||'care',false);CareMotion.marker();

function planMarkdown(){
  let items=(REPORT.findings||[]).filter(f=>['probably_safe_cleanup','manual_review'].includes(f.disposition)&&(f.estimated_reclaimable_bytes||0)>0).sort((a,b)=>(b.priority_score||0)-(a.priority_score||0));
  let rs=REPORT.reclaim_summary||{},ah=REPORT.audit_health||{};
  let md=[
    '# ReconSpace Review / Approval Plan','','**Mode: PLAN ONLY — NO EXECUTION**','',
    `- Scan root: \`${String(REPORT.stats?.root||'').replaceAll('`',"'")}\``,
    `- Profile: **${REPORT.profile||''}**`,
    `- Pending items: **${items.length}**`,
    `- Audit evidence quality: **${ah.coverage_grade||'unknown'} (${ah.coverage_score??'n/a'}/100)**`,
    '- Scope: File/folder candidates are limited to the selected root. Application, process, persistence, virtualization and Windows platform evidence can describe the wider host.',
    `- Conservative non-overlapping path candidates: **${bytes(rs.path_candidates_nonoverlap_bytes||0)}**`,
    `- Duplicate potential (separate / non-additive): **${bytes(rs.duplicate_potential_bytes_separate||0)}**`,
    `- Application potential (separate / non-additive): **${bytes(rs.application_potential_bytes_separate||0)}**`,
    `- Platform potential (separate / non-additive): **${bytes(rs.platform_potential_bytes_separate||0)}**`,
    '','## Guardrails','',
    '- No filesystem, application, container, VM, service, task, Registry, driver or Windows cleanup action is executed by this plan.',
    '- Every item remains pending review until ownership, current use, backup/retention needs and the supported management workflow are confirmed.',
    '- DO NOT TOUCH and INTENTIONAL TOOLING findings are excluded from the actionable total.',
    '- Reclaim estimates are triage estimates, not guarantees.',
    '- Path, duplicate, application and platform potentials can overlap and MUST NOT be added together without manual review.',
    '','## Audit depth',''
  ];
  (ah.depth_domains||[]).forEach(d=>{
    let limits=(d.limitations||[]).slice(0,6).map(x=>String(x).replaceAll('_',' ')).join(', ');
    md.push(`- **${d.title}: ${String(d.status||'unknown').replaceAll('_',' ').toUpperCase()}** — ${d.checks_succeeded||0}/${d.checks_requested||0} applicable checks succeeded${limits?`; limited/unavailable: ${limits}`:''}`);
  });
  md.push('','## Ranked pending items','');
  items.forEach((f,i)=>{
    let p=String(f.path||'').replaceAll('`',"'");
    md.push(
      `### [ ] RS-${String(i+1).padStart(4,'0')} — ${f.title}`,
      '- Approval: **PENDING_REVIEW**',
      `- Path: \`${p}\``,
      `- Observed / estimated reclaimable: **${bytes(f.size_bytes)} / ${bytes(f.estimated_reclaimable_bytes)}**`,
      `- Disposition: **${f.disposition}** [Tier ${f.tier || (f.disposition==='probably_safe_cleanup'?1:2)}] | Risk: **${f.risk}** | Confidence: **${f.confidence}** | Priority: **${Number(f.priority_score||0).toFixed(1)}**`,
      `- Why it exists: ${f.why_it_exists}`,
      `- Recommended management: ${f.recommendation}`,
      `- Risk if removed: ${f.removal_risk}`,
      '- Execution: **NONE**',''
    );
  });
  return md.join('\n');
}

$('#exportPlan').onclick=()=>{
  if(!REPORT)return;
  let blob=new Blob([planMarkdown()],{type:'text/markdown'}),a=document.createElement('a');
  a.href=URL.createObjectURL(blob);
  a.download='reconspace-approval-plan.md';
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
};

$('#export').onclick=()=>{
  if(!REPORT)return;
  let blob=new Blob([JSON.stringify(REPORT,null,2)],{type:'application/json'}),a=document.createElement('a');
  a.href=URL.createObjectURL(blob);
  let dt=(REPORT.stats?.finished_at||'').replaceAll(':','-').replaceAll('+','_');
  a.download=`reconspace-${REPORT.profile||'scan'}-${dt||'audit'}.json`;
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
};

function startAuditWithAI(){
  if($('#autoAiReview')) $('#autoAiReview').checked = true;
  let prov = $('#aiProviderSelectPre') ? $('#aiProviderSelectPre').value : '';
  let key = $('#aiApiKeyInputPre') ? $('#aiApiKeyInputPre').value.trim() : '';
  let mod = $('#aiModelInputPre') ? $('#aiModelInputPre').value.trim() : '';
  let ep = $('#aiEndpointInputPre') ? $('#aiEndpointInputPre').value.trim() : '';
  try{
    if(prov) localStorage.setItem('rs_ai_provider', prov);
    if(key) localStorage.setItem('rs_ai_key', key);
    if(mod) localStorage.setItem('rs_ai_model', mod);
    if(ep) localStorage.setItem('rs_ai_endpoint', ep);
  }catch(e){}
  navigatePage('home');
  $('#scan').click();
}

let DEBLOAT_TWEAKS = [];
async function loadDebloatTweaks(force = false){
  const container = document.getElementById('debloatContainer');
  if(!container && !force) return;
  try {
    const res = await fetch('/api/debloat/list', {
      headers: {'X-ReconSpace-Token': token}
    });
    const data = await res.json();
    if(!data.ok) throw new Error(data.error || 'Request failed');
    if(Array.isArray(data.tweaks)){
      DEBLOAT_TWEAKS = data.tweaks;
      renderDebloatCards();
    }
  } catch(e){
    if(container) container.innerHTML = `<div style="grid-column:1/-1;color:var(--bad)">Failed to load debloat status: ${esc(e.message)}</div>`;
  }
}

function renderDebloatCards(){
  const container = document.getElementById('debloatContainer');
  if(!container) return;
  if(!DEBLOAT_TWEAKS.length){
    container.innerHTML = '<div style="grid-column:1/-1;color:var(--text-dim)">No debloat tweaks available.</div>';
    return;
  }
  container.innerHTML = DEBLOAT_TWEAKS.map(t => {
    const active = t.active;
    const badge = active 
      ? '<span class="badge safe" style="font-weight:700">✓ Stripped (Active)</span>' 
      : '<span class="badge" style="background:var(--card-hover);color:var(--text-dim)">Windows Default</span>';
    const actionBtn = active
      ? `<button type="button" class="secondary" style="font-size:11px;padding:4px 10px" onclick="toggleDebloat('${t.id}', false)">Revert to Default</button>`
      : `<button type="button" class="primary" style="font-size:11px;padding:4px 10px" onclick="toggleDebloat('${t.id}', true)">⚡ Apply Tweak</button>`;
    return `
      <div class="hub-card" style="display:flex;flex-direction:column;justify-content:space-between">
        <div>
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
            <div class="hub-card-title">${esc(t.title)}</div>
            ${badge}
          </div>
          <div class="hub-card-desc">${esc(t.description)}</div>
        </div>
        <div style="display:flex;justify-content:space-between;align-items:center;margin-top:12px;gap:8px">
          ${actionBtn}
          <button type="button" class="secondary" style="font-size:10px;padding:3px 6px" onclick="viewTweakRecipe('${t.id}', ${!active})">View Recipe</button>
        </div>
      </div>
    `;
  }).join('');
}

async function toggleDebloat(tweakId, enable){
  const btn = event.target;
  const orig = btn.innerText;
  btn.disabled = true;
  btn.innerText = enable ? 'Applying...' : 'Reverting...';
  try {
    const res = await fetch('/api/debloat/toggle', {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-ReconSpace-Token': token},
      body: JSON.stringify({id: tweakId, enable: enable})
    });
    const data = await res.json();
    if(data.ok){
      await loadDebloatTweaks(true);
    } else {
      alert('Debloat Error: ' + (data.message || 'Action failed'));
    }
  } catch(e){
    alert('Request failed: ' + e.message);
  } finally {
    btn.disabled = false;
    btn.innerText = orig;
  }
}

async function viewTweakRecipe(tweakId, enable){
  try {
    const res = await fetch('/api/debloat/recipe', {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-ReconSpace-Token': token},
      body: JSON.stringify({id: tweakId, enable: enable})
    });
    const data = await res.json();
    if(data.ok && data.recipe){
      prompt('PowerShell Recipe (Ctrl+C to copy):', data.recipe);
    }
  } catch(e){}
}

async function runMaintenanceTask(task){
  const btn = event.target;
  const orig = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = '⏳ Running...';
  try {
    const res = await fetch('/api/maintenance/run', {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-ReconSpace-Token': token},
      body: JSON.stringify({task: task})
    });
    const data = await res.json();
    if(data.ok){
      alert(data.message || 'Task completed successfully.');
      if(REPORT && data.ram && REPORT.collectors){
        const coll = REPORT.collectors.find(c => c.name === 'system_memory_status');
        if(coll && coll.data){
          coll.data.available_physical_bytes = data.ram.available_bytes;
          coll.data.used_physical_bytes = data.ram.used_bytes;
          coll.data.memory_load_pct = data.ram.load_percent;
          render();
        }
      }
    } else {
      alert('Maintenance failed: ' + (data.message || data.error || 'Unknown error'));
    }
  } catch(e){
    alert('Request error: ' + e.message);
  } finally {
    btn.disabled = false;
    btn.innerHTML = orig;
  }
}

async function handleReportImport(e){
  let file = e.target.files && e.target.files[0];
  if(!file) return;
  if(file.size > MAX_IMPORTED_REPORT_BYTES){
    alert('Report file is too large (max 64MB)');
    return;
  }
  try{
    let text = await file.text();
    let imported = validateImportedReport(JSON.parse(text));
    REPORT = imported;
    $('#scanComposer').classList.remove('scanning-active');
    $('#summary').classList.remove('hidden');
    renderMetrics();
    renderCareResults();
    navigatePage(currentPage === 'home' || currentPage === 'settings' ? 'home' : currentPage, false);
    if(currentPage === 'ai'){
      switchTab('ai_review');
    }
  }catch(err){
    alert('Failed to load report: ' + err.message);
  }finally{
    e.target.value = '';
  }
}

$('#profile').onchange=profileHint;
initTabs();
profileHint();
poll();
loadDetectedCLIs();
</script>
</body>
</html>'''.replace("__PROFILES__", profiles).replace("__VERSION__", __version__).replace("__CARE_CSS__", "\n".join(files("reconspace").joinpath("assets", name).read_text(encoding="utf-8") for name in ("care.css", "experience.css", "care-flow.css", "benchmark.css", "optimizer.css", "quick-clean.css", "smart-care.css", "theme.css", "desktop-shell.css"))).replace("__CARE_MOTION__", files("reconspace").joinpath("assets/care-motion.js").read_text(encoding="utf-8")).replace("__SPACE_LENS__", files("reconspace").joinpath("assets/space-lens.js").read_text(encoding="utf-8")).replace("__CARE_FLOW__", files("reconspace").joinpath("assets/care-flow.js").read_text(encoding="utf-8")).replace("__BENCHMARK_JS__", files("reconspace").joinpath("assets/benchmark.js").read_text(encoding="utf-8")).replace("__OPTIMIZER_JS__", files("reconspace").joinpath("assets/optimizer.js").read_text(encoding="utf-8")).replace("__QUICK_CLEAN_JS__", "\n".join(files("reconspace").joinpath("assets", name).read_text(encoding="utf-8") for name in ("quick-clean.js", "apps-startup.js", "smart-care.js"))).replace("__LOGO__", logo)


@lru_cache(maxsize=1)
def _page() -> bytes:
    """The dashboard never changes while the app runs, so build it once."""
    return _html().encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = f"ReconSpace/{__version__}"

    def log_message(self, fmt: str, *args) -> None:
        return

    def _host_ok(self) -> bool:
        """Refuse other host names, so a website cannot point its own domain at this server."""
        host = self.headers.get("Host", "")
        name = host[1:].partition("]")[0] if host.startswith("[") else host.partition(":")[0]
        return not host or name.lower() in LOCAL_HOSTS

    def _body(self, limit: int = 4 * 1024 * 1024) -> dict:
        """Read a JSON object. Raises ValueError with a message that is safe to show."""
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > limit:
            raise ValueError("request body too large")
        body = json.loads(self.rfile.read(length) or b"{}", parse_constant=_reject_json_constant) if length else {}
        if not isinstance(body, dict):
            raise ValueError("request body must be a JSON object")
        return body

    def _change(self, action) -> None:
        """Run one action that changes the PC and send its JSON result."""
        if not CHANGE_LOCK.acquire(blocking=False):
            self._send_json({"ok": False, "success": False, "error": "Another change is still running. Wait for it to finish."}, 409)
            return
        try:
            result = action()
        except (ValueError, TypeError) as exc:
            self._send_json({"ok": False, "success": False, "error": f"invalid request: {exc}"}, 400)
        except Exception as exc:
            self._send_json({"ok": False, "success": False, "error": f"{type(exc).__name__}: {exc}"}, 500)
        else:
            failed = result.get("ok") is False or result.get("success") is False
            self._send_json(result, 400 if failed else 200)
        finally:
            CHANGE_LOCK.release()

    def _token_ok(self) -> bool:
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        provided = qs.get("token", [""])[0] or self.headers.get("X-ReconSpace-Token", "")
        return secrets.compare_digest(provided.encode("utf-8"), TOKEN.encode("utf-8"))

    def _headers(self, content_type: str, length: int) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("Content-Length", str(length))

    def _send_json(self, obj: object, status: int = 200) -> None:
        payload = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._headers("application/json; charset=utf-8", len(payload))
        self.end_headers()
        self.wfile.write(payload)

    def _send_text(self, text: str, status: int = 400) -> None:
        payload = text.encode("utf-8", "replace")
        self.send_response(status)
        self._headers("text/plain; charset=utf-8", len(payload))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if not self._host_ok():
            self._send_json({"error": "unexpected host name"}, 403)
            return
        if parsed.path in {f"/assets/care-{name}.webp" for name in ("smart", "cleanup", "protection", "performance", "applications", "clutter")}:
            payload = files("reconspace").joinpath("assets", parsed.path.rsplit("/", 1)[-1]).read_bytes()
            self.send_response(200)
            self._headers("image/webp", len(payload))
            self.end_headers()
            self.wfile.write(payload)
            return
        if parsed.path == "/":
            payload = _page()
            self.send_response(200)
            self._headers("text/html; charset=utf-8", len(payload))
            self.end_headers()
            self.wfile.write(payload)
            return
        if not self._token_ok():
            self._send_json({"error": "invalid local session token"}, 403)
            return
        if parsed.path == "/api/status":
            self._send_json(STATE.snapshot())
            return
        if parsed.path == "/api/report":
            with STATE.lock:
                report = STATE.report
            if report is None:
                self._send_json({"error": "no report yet"}, 404)
            else:
                self._send_json(report)
            return
        if parsed.path == "/api/ai-prompt":
            with STATE.lock:
                report = STATE.report
            if report is None:
                report = _sample_preview_report()
            sys_prompt, user_prompt, summary = build_advisor_prompt(report, redact=True)
            combined = f"--- SYSTEM PROMPT ---\n{sys_prompt}\n\n--- USER PROMPT ---\n{user_prompt}\n"
            self._send_json({"prompt": combined, "sanitization": summary})
            return
        if parsed.path == "/api/ai-clis":
            self._send_json({"ok": True, "clis": detect_available_clis()})
            return
        if parsed.path == "/api/debloat/list":
            self._send_json({"ok": True, "tweaks": list_all_tweaks()})
            return
        if parsed.path == "/api/maintenance/status":
            self._send_json({"ok": True, "status": get_all_maintenance_status()})
            return
        if parsed.path == "/api/care/status":
            self._send_json(CARE.snapshot())
            return
        if parsed.path == "/api/care/result":
            with CARE.lock:
                scan = CARE.result
            self._send_json(scan.to_dict() if scan else {"error": "no scan yet"}, 200 if scan else 404)
            return
        if parsed.path == "/api/quick-clean":
            self._send_json(quickclean.scan_progress(parse_qs(parsed.query).get("job", [""])[0]))
            return
        if parsed.path == "/api/startup":
            self._send_json({"ok": True, "items": startup.public(startup.list_startup())})
            return
        if parsed.path == "/api/apps":
            self._send_json({"ok": True, "items": apps.public(apps.list_apps())})
            return
        if parsed.path == "/api/history":
            recycle_bin = query_recycle_bin()  # it may have been emptied in Windows itself
            if recycle_bin.get("ok") and not recycle_bin["item_count"]:
                history.drop_all_receipts()
            self._send_json(history.summary())
            return
        if parsed.path == "/api/history/receipt":
            found = history.receipt(parse_qs(parsed.query).get("id", [""])[0])
            self._send_json({"ok": True, "items": found["items"]} if found else {"ok": False, "error": "There is no record of what this cleanup moved."}, 200 if found else 404)
            return
        if parsed.path == "/api/keep":
            self._send_json({"ok": True, "items": keeplist.public()})
            return
        if parsed.path == "/api/recycle-bin":
            self._send_json({"ok": True, "recycle_bin": query_recycle_bin(), "drives": quickclean.drive_space()})
            return
        if parsed.path == "/api/benchmark/profiles":
            self._send_json({"ok": True, "profiles": get_catalog_manifests()})
            return
        if parsed.path == "/api/benchmark/reports/latest":
            with BENCHMARK_STATE.lock:
                rpt = BENCHMARK_STATE.report
            if rpt is None:
                self._send_json({"error": "no benchmark report yet"}, 404)
            else:
                self._send_json(rpt)
            return
        if parsed.path.startswith("/api/benchmark/reports/"):
            report_id = parsed.path.rsplit("/", 1)[-1]
            with BENCHMARK_STATE.lock:
                rpt = BENCHMARK_STATE.reports_history.get(report_id) or BENCHMARK_STATE.report
            if rpt is None or (report_id != "latest" and rpt.get("report_id") != report_id):
                self._send_json({"error": f"report {report_id} not found"}, 404)
            else:
                self._send_json(rpt)
            return
        if parsed.path.startswith("/api/benchmark/scans/"):
            scan_id = parsed.path.rsplit("/", 1)[-1]
            with BENCHMARK_STATE.lock:
                snap = BENCHMARK_STATE.snapshot()
                curr_report = BENCHMARK_STATE.report
            self._send_json({
                "ok": True,
                "scan_id": scan_id,
                "state": snap,
                "report_id": curr_report.get("report_id") if curr_report else None,
            })
            return
        if parsed.path.startswith("/api/benchmark/plans/"):
            plan_id = parsed.path.rsplit("/", 1)[-1]
            with BENCHMARK_STATE.lock:
                plan = BENCHMARK_STATE.plans.get(plan_id)
            if plan is None:
                self._send_json({"error": f"plan {plan_id} not found"}, 404)
            else:
                self._send_json(plan)
            return

        if parsed.path == "/api/actions/plan":
            plan = build_action_plan()
            self._send_json(plan)
            return
        if parsed.path == "/api/actions/ledgers":
            ledgers = list_action_ledgers()
            self._send_json({"ok": True, "ledgers": ledgers})
            return
        if parsed.path == "/api/actions/export-intune":
            buffer = io.BytesIO()
            export_fleet_intune(buffer)
            payload = buffer.getvalue()
            self.send_response(200)
            self._headers("application/zip", len(payload))
            self.send_header("Content-Disposition", 'attachment; filename="ReconSpace-Intune-Remediation.zip"')
            self.end_headers()
            self.wfile.write(payload)
            return

        self._send_json({"error": "not found"}, 404)

    def _refuse(self, error: str) -> None:
        """Answer 403. A body left unread makes Windows drop the connection, and the answer with it."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if 0 < length <= 64 * 1024:
                self.connection.settimeout(5)
                self.rfile.read(length)
        except (OSError, ValueError):
            pass
        self._send_json({"error": error}, 403)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if not self._host_ok():
            self._refuse("unexpected host name")
            return
        if not self._token_ok():
            self._refuse("invalid local session token")
            return

        if parsed.path == "/api/cancel":
            with STATE.lock:
                running = STATE.running
                if running:
                    STATE.cancel_event.set()
                    STATE.progress = {"phase": "cancelling"}
            self._send_json({"ok": True, "running": running}, 202 if running else 200)
            return

        if parsed.path == "/api/ai-prompt":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}", parse_constant=_reject_json_constant) if length > 0 else {}
                custom_report = body.get("report") if isinstance(body, dict) else None
                if custom_report is None:
                    with STATE.lock:
                        custom_report = STATE.report
                if custom_report is None:
                    custom_report = _sample_preview_report()
                sys_prompt, user_prompt, summary = build_advisor_prompt(custom_report, redact=True)
                combined = f"--- SYSTEM PROMPT ---\n{sys_prompt}\n\n--- USER PROMPT ---\n{user_prompt}\n"
                self._send_json({"prompt": combined, "sanitization": summary})
                return
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, 500)
                return

        if parsed.path == "/api/ai-review":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 0 or length > 50 * 1024 * 1024:
                    self._send_text("request body too large", 413)
                    return
                body = json.loads(self.rfile.read(length) or b"{}", parse_constant=_reject_json_constant)
                if not isinstance(body, dict):
                    self._send_text("request body must be a JSON object", 400)
                    return
                custom_report = body.get("report")
                if custom_report is None:
                    with STATE.lock:
                        custom_report = STATE.report
                if not custom_report or not isinstance(custom_report, dict):
                    self._send_text("no report available to review", 400)
                    return
                provider = str(body.get("provider") or "heuristic")
                api_key = str(body.get("api_key") or "")
                model = str(body.get("model") or "")
                endpoint = str(body.get("endpoint") or "")
                redact = bool(body.get("redact", True))
                cli_command = str(body.get("cli_command") or "")
                cli_args = str(body.get("cli_args") or "")
                fallback_to_heuristic = bool(body.get("fallback_to_heuristic", True))
                cfg = AIProviderConfig(
                    provider=provider,
                    api_key=api_key,
                    model=model,
                    endpoint=endpoint,
                    cli_command=cli_command,
                    cli_args=cli_args,
                    fallback_to_heuristic=fallback_to_heuristic,
                )
                result = query_ai_advisor(custom_report, config=cfg, redact=redact)
                self._send_json(ai_review_to_json(result))
                return
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, 500)
                return

        if parsed.path == "/api/debloat/toggle":
            def toggle() -> dict:
                body = self._body()
                tweak_id, enable = str(body.get("id") or ""), body.get("enable", True)
                if not isinstance(enable, bool):
                    raise ValueError("enable must be true or false")
                ok, message = apply_debloat_tweak(tweak_id, enable)
                if ok:
                    history.record("setting", message)
                return {"ok": ok, "message": message, "tweak": get_tweak_status(tweak_id)}
            self._change(toggle)
            return

        if parsed.path == "/api/debloat/recipe":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}", parse_constant=_reject_json_constant) if length > 0 else {}
                tweak_id = str(body.get("id") or "")
                enable = bool(body.get("enable", True))
                recipe = generate_powershell_recipe(tweak_id, enable)
                self._send_json({"ok": True, "recipe": recipe})
                return
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, 500)
                return

        if parsed.path in {"/api/maintenance/run", "/api/action/maintenance"}:
            try:
                body = self._body()
                task = str(body.get("task") or body.get("task_id") or "")
                if task == "purge_ram":
                    ok, freed, message = purge_standby_ram()
                    result = {"ok": ok, "freed_bytes": freed, "message": message, "ram": get_ram_info()}
                else:
                    ok, message = run_maintenance_task(task)
                    result = {"ok": ok, "message": message, "task_id": task}
                    if not ok:
                        result["error"] = message
            except (ValueError, TypeError) as exc:
                self._send_json({"ok": False, "error": f"invalid request: {exc}"}, 400)
                return
            except Exception as exc:
                self._send_json({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 500)
                return
            self._send_json(result, 400 if str(result.get("error", "")).startswith("Unknown maintenance task") else 200)
            return

        if parsed.path == EXECUTE_CLEANUP_ROUTE:
            def recycle_selected() -> dict:
                body = self._body(10 * 1024 * 1024)
                paths = body.get("paths")
                if not isinstance(paths, list):
                    raise ValueError("paths must be a list")
                if body.get("confirm") is not True:
                    return {"ok": False, "error": "Explicit user confirmation required"}
                with STATE.lock:
                    groups = list((STATE.report or {}).get("duplicates") or [])
                # An imported report lives only in the browser, so it sends its own groups along.
                groups += [g for g in body.get("duplicates") or [] if isinstance(g, dict)]
                text = [path for path in paths if isinstance(path, str) and path.strip()]
                allowed, held = protect_last_copies(text, groups)
                started = time.time()
                with recording() as moved:
                    result = execute_action_pipeline(allowed, dry_run=False, confirm=True)
                done = [a for a in result["actions"] if a["status"] == "SUCCESS_RECYCLED"]
                rejected = [{"path": a["path"], "reason": a["detail"]} for a in result["actions"] if a["status"] != "SUCCESS_RECYCLED"]
                rejected += held + [{"path": str(path or ""), "reason": "Invalid or empty path"} for path in paths if path not in text]
                recycled = [a["path"] for a in done]
                if done:
                    history.record("clean", f"{len(done)} reviewed item{'' if len(done) == 1 else 's'}", moved_bytes=result["total_freed_bytes"], moved=moved, started=started)
                with STATE.lock:
                    if STATE.report:
                        _forget_recycled(STATE.report, {os.path.normcase(path) for path in recycled})
                return {
                    "ok": True, "recycled_count": len(done), "rejected_count": len(rejected), "freed_bytes": result["total_freed_bytes"],
                    "recycled_paths": recycled, "rejected_items": rejected, "recycle_bin": query_recycle_bin(),
                }
            self._change(recycle_selected)
            return

        if parsed.path in {"/api/action/apply", "/api/action/execute"}:
            def pipeline() -> dict:
                body = self._body(10 * 1024 * 1024)
                paths = body.get("paths", [])
                if not isinstance(paths, list):
                    raise ValueError("paths must be a list")
                return {"ok": True, "result": execute_action_pipeline(
                    paths, dry_run=body.get("dry_run", True) is not False, confirm=body.get("confirm") is True,
                )}
            self._change(pipeline)
            return

        if parsed.path == "/api/quick-clean/run":
            def quick() -> dict:
                body = self._body()
                ids = body.get("ids")
                if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
                    raise ValueError("ids must be a list of item IDs")
                return quickclean.clean(ids, confirm=body.get("confirm") is True)
            self._change(quick)
            return

        if parsed.path == "/api/startup/toggle":
            def switch() -> dict:
                body = self._body()
                if not isinstance(body.get("enabled"), bool):
                    raise ValueError("enabled must be true or false")
                result = startup.set_startup(str(body.get("id") or ""), body["enabled"])
                if result["ok"]:
                    history.record("startup", f"{result['name']}: start with Windows {'on' if result['enabled'] else 'off'}")
                return result
            self._change(switch)
            return

        if parsed.path == "/api/apps/uninstall":
            def remove_app() -> dict:
                body = self._body()
                result = apps.uninstall(str(body.get("id") or ""), confirm=body.get("confirm") is True)
                if result["ok"]:
                    history.record("uninstall", f"{result['name']}: {'uninstalled' if result['finished'] else 'uninstaller opened'}")
                return result
            self._change(remove_app)
            return

        if parsed.path == "/api/apps/leftovers":
            def look() -> dict:
                return apps.leftovers(str(self._body().get("id") or ""))
            self._change(look)
            return

        if parsed.path == "/api/apps/leftovers/clean":
            def remove_leftovers() -> dict:
                body = self._body()
                started = time.time()
                with recording() as moved:
                    result = apps.clean_leftovers(str(body.get("id") or ""), confirm=body.get("confirm") is True)
                if result["ok"]:
                    history.record("clean", f"Leftovers of {result['name']}", moved_bytes=result["moved_bytes"], moved=moved, started=started)
                return result
            self._change(remove_leftovers)
            return

        if parsed.path == "/api/care/clean":
            def care_clean() -> dict:
                body = self._body()
                ids = body.get("item_ids")
                if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
                    raise ValueError("item_ids must be a list of item IDs")
                with CARE.lock:
                    scan = CARE.result
                if scan is None or body.get("scan_id") != scan.scan_id:
                    return {"ok": False, "error": "These results are out of date. Scan again."}
                CARE.report_cleaned([])
                return careactions.clean_selected(scan, ids, confirm=body.get("confirm") is True, progress=CARE.report_cleaned)
            self._change(care_clean)
            return

        if parsed.path == "/api/care/close-apps":
            def close_programs() -> dict:
                body = self._body()
                programs = body.get("programs")
                if not isinstance(programs, list) or not all(isinstance(name, str) for name in programs):
                    raise ValueError("programs must be a list of names")
                with CARE.lock:
                    scan = CARE.result
                if scan is None or body.get("scan_id") != scan.scan_id:
                    return {"ok": False, "error": "These results are out of date. Scan again."}
                return careactions.close_apps(scan, programs, confirm=body.get("confirm") is True)
            self._change(close_programs)
            return

        if parsed.path == "/api/care/keep":
            def keep() -> dict:
                body = self._body()
                with CARE.lock:
                    scan = CARE.result
                if scan is None or body.get("scan_id") != scan.scan_id:
                    return {"ok": False, "error": "These results are out of date. Scan again."}
                return careactions.keep_item(scan, str(body.get("id") or ""))
            self._change(keep)
            return

        if parsed.path == "/api/keep/release":
            def release() -> dict:
                return keeplist.release(str(self._body().get("id") or ""))
            self._change(release)
            return

        if parsed.path == "/api/history/restore":
            def put_back() -> dict:
                body = self._body()
                return restore.restore(str(body.get("id") or ""), confirm=body.get("confirm") is True)
            self._change(put_back)
            return

        if parsed.path == "/api/care/scan":
            self._send_json({"ok": True}, 202) if CARE.start() else self._send_json({"ok": False, "error": "A scan is already running."}, 409)
            return

        if parsed.path == "/api/care/cancel":
            CARE.cancel_event.set()
            self._send_json({"ok": True})
            return

        if parsed.path in {"/api/care/defender", "/api/care/app-updates", "/api/care/app-update", "/api/care/settings"}:
            try:
                body = self._body()
                result = {
                    "defender": lambda: carehost.defender_action(str(body.get("action") or "")),
                    "app-updates": carehost.app_updates,
                    "app-update": lambda: carehost.update_app(str(body.get("id") or "")),
                    "settings": lambda: carehost.open_settings(str(body.get("page") or "")),
                }[parsed.path.rsplit("/", 1)[-1]]()
            except (ValueError, OSError) as exc:
                result = {"ok": False, "error": str(exc)}
            self._send_json(result, 200 if result["ok"] else 400)
            return

        if parsed.path == "/api/recycle-bin/empty":
            def empty() -> dict:
                ok, freed, message = empty_recycle_bin(confirm=self._body().get("confirm") is True)
                return {"ok": ok, "freed_bytes": freed, "message": message, "recycle_bin": query_recycle_bin(), **({} if ok else {"error": message})}
            self._change(empty)
            return

        if parsed.path == "/api/action/open-recycle-bin":
            try:
                start_detached(["explorer.exe", "shell:RecycleBinFolder"])
                self._send_json({"ok": True, "message": "Opened Windows Recycle Bin folder."})
            except OSError as exc:
                self._send_json({"ok": False, "error": str(exc)}, 500)
            return

        if parsed.path == "/api/system/restart-admin":
            ok, message = _restart_as_admin()
            self._send_json({"ok": ok, "message": message, **({} if ok else {"error": message})}, 200 if ok else 400)
            return

        if parsed.path == "/api/benchmark/scans":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}", parse_constant=_reject_json_constant) if length > 0 else {}
                with BENCHMARK_STATE.lock:
                    if BENCHMARK_STATE.running:
                        self._send_json({"error": "A benchmark scan is already running"}, 409)
                        return
                    BENCHMARK_STATE.running = True
                    BENCHMARK_STATE.error = ""
                    BENCHMARK_STATE.cancel_event.clear()
                    BENCHMARK_STATE.progress = {"phase": "starting"}

                profiles = body.get("profiles", ["cis-win11-v3-l1"])
                mode = body.get("mode", "effective")
                include_elevated = bool(body.get("include_elevated", False))

                def _worker() -> None:
                    try:
                        def _prog(p: dict) -> None:
                            with BENCHMARK_STATE.lock:
                                BENCHMARK_STATE.progress = p

                        rpt = run_benchmark_audit(
                            profile_ids=profiles,
                            mode=mode,
                            include_elevated=include_elevated,
                            progress_callback=_prog,
                            cancel_event=BENCHMARK_STATE.cancel_event,
                        )
                        rpt_dict = rpt.to_dict()
                        with BENCHMARK_STATE.lock:
                            BENCHMARK_STATE.report = rpt_dict
                            BENCHMARK_STATE.reports_history[rpt.report_id] = rpt_dict
                            BENCHMARK_STATE.progress = {"phase": "complete"}
                            BENCHMARK_STATE.scan_id = rpt.scan_id
                    except Exception as exc:
                        with BENCHMARK_STATE.lock:
                            BENCHMARK_STATE.error = str(exc)
                            BENCHMARK_STATE.progress = {"phase": "error", "error": str(exc)}
                    finally:
                        with BENCHMARK_STATE.lock:
                            BENCHMARK_STATE.running = False

                t = threading.Thread(target=_worker, name="benchmark_audit_worker", daemon=True)
                t.start()

                self._send_json({"ok": True, "scan_id": "active", "status_url": "/api/benchmark/scans/active"}, 202)
                return
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, 500)
                return

        if "/api/benchmark/scans/" in parsed.path and parsed.path.endswith("/cancel"):
            with BENCHMARK_STATE.lock:
                if BENCHMARK_STATE.running:
                    BENCHMARK_STATE.cancel_event.set()
                    BENCHMARK_STATE.progress = {"phase": "cancelling"}
            self._send_json({"ok": True, "cancelled": True}, 202)
            return

        if "/api/benchmark/reports/" in parsed.path and parsed.path.endswith("/export"):
            try:
                parts = parsed.path.strip("/").split("/")
                report_id = parts[3]  # .../{id}/export
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}", parse_constant=_reject_json_constant) if length > 0 else {}
                export_fmt = body.get("format", "json")
                redact = bool(body.get("redact", True))

                with BENCHMARK_STATE.lock:
                    rpt_data = BENCHMARK_STATE.reports_history.get(report_id) or BENCHMARK_STATE.report

                if not rpt_data:
                    self._send_json({"error": "report not found"}, 404)
                    return

                rpt_obj = report_from_dict(rpt_data)

                if export_fmt == "csv":
                    content = export_findings_csv(rpt_obj, redact=redact)
                    data_bytes = content.encode("utf-8")
                    self.send_response(200)
                    self._headers("text/csv; charset=utf-8", len(data_bytes))
                    self.end_headers()
                    self.wfile.write(data_bytes)
                    return
                elif export_fmt == "html":
                    content = export_report_html(rpt_obj, redact=redact)
                    data_bytes = content.encode("utf-8")
                    self.send_response(200)
                    self._headers("text/html; charset=utf-8", len(data_bytes))
                    self.end_headers()
                    self.wfile.write(data_bytes)
                    return
                else:
                    content = export_report_json(rpt_obj, redact=redact)
                    data_bytes = content.encode("utf-8")
                    self.send_response(200)
                    self._headers("application/json; charset=utf-8", len(data_bytes))
                    self.end_headers()
                    self.wfile.write(data_bytes)
                    return
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, 500)
                return

        if parsed.path == "/api/benchmark/plans":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}", parse_constant=_reject_json_constant) if length > 0 else {}
                report_id = body.get("report_id")
                selected_ids = body.get("selected_ids")

                with BENCHMARK_STATE.lock:
                    rpt_data = BENCHMARK_STATE.reports_history.get(report_id) or BENCHMARK_STATE.report

                if not rpt_data:
                    self._send_json({"error": "report not found"}, 404)
                    return

                rpt_obj = report_from_dict(rpt_data)
                plan = build_remediation_plan(rpt_obj, selected_assessment_ids=selected_ids)
                plan_dict = plan.to_dict()
                with BENCHMARK_STATE.lock:
                    BENCHMARK_STATE.plans[plan.plan_id] = plan_dict

                self._send_json(plan_dict, 201)
                return
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, 500)
                return

        if parsed.path in {"/api/actions/apply", "/api/actions/execute"}:
            def apply_plan() -> dict:
                body = self._body()
                ids = body.get("approved_ids")
                if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
                    raise ValueError("approved_ids must be a list of item IDs")
                result = execute_action_plan(
                    body.get("plan") or build_action_plan(), dry_run=body.get("dry_run", True) is not False,
                    confirm=body.get("confirm") is True, approved_ids=ids, create_restore_point=body.get("create_restore_point", True) is not False,
                )
                applied = sum(action["status"] == "SUCCESS" for action in result["actions"])
                if applied and not result["dry_run"]:
                    history.record("setting", f"Optimizer: {applied} change{'' if applied == 1 else 's'} applied")
                return result
            self._change(apply_plan)
            return

        if parsed.path == "/api/actions/rollback":
            def undo() -> dict:
                result = rollback_action_ledger(str(self._body().get("ledger_id") or ""))
                undone = result.get("total_rolled_back", 0)
                if undone:
                    history.record("setting", f"Optimizer: {undone} change{'' if undone == 1 else 's'} undone")
                return result
            self._change(undo)
            return

        if parsed.path != "/api/scan":
            self._send_json({"error": "not found"}, 404)
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or length > 1024 * 1024:
                self._send_text("request body too large", 413)
                return
            body = json.loads(self.rfile.read(length) or b"{}", parse_constant=_reject_json_constant)
            if not isinstance(body, dict):
                self._send_text("request body must be a JSON object", 400)
                return
            root_value = body.get("root", "C:\\")
            root = _request_path(root_value, "scan root")
            if not os.path.exists(root):
                self._send_text(f"scan root does not exist: {root}", 400)
                return
            if not os.path.isdir(root):
                self._send_text(f"scan root is not a directory: {root}", 400)
                return
            profile = str(body.get("profile") or "deep")
            if profile not in PROFILE_DEFAULTS:
                self._send_text("invalid scan profile", 400)
                return
            dup_raw = body.get("duplicate_min_mb")
            if dup_raw in {None, ""}:
                dup = None
            elif isinstance(dup_raw, bool) or not isinstance(dup_raw, int):
                self._send_text("duplicate_min_mb must be an integer", 400)
                return
            else:
                dup = dup_raw
            if dup is not None and not 1 <= dup <= 1024 * 1024:
                self._send_text("duplicate_min_mb out of range", 400)
                return
            exclusions_raw = body.get("excluded_paths") or []
            if not isinstance(exclusions_raw, list) or len(exclusions_raw) > 50:
                self._send_text("excluded_paths must be a list of at most 50 paths", 400)
                return
            exclusions: list[str] = []
            for item in exclusions_raw:
                p = _request_path(item, "excluded path")
                if not _scope_contains(root, p):
                    self._send_text(f"excluded path must be a strict descendant of scan root: {p}", 400)
                    return
                exclusions.append(p)
            keep_raw = body.get("keep_paths") or []
            if not isinstance(keep_raw, list) or len(keep_raw) > 100:
                self._send_text("keep_paths must be a list of at most 100 paths", 400)
                return
            keep_paths: list[str] = []
            for item in keep_raw:
                p = _request_path(item, "keep path")
                if not _scope_equal_or_contains(root, p):
                    self._send_text(f"keep path must be the scan root or a descendant: {p}", 400)
                    return
                keep_paths.append(p)

            rule_raw = body.get("rule_pack_paths") or []
            if not isinstance(rule_raw, list) or len(rule_raw) > 20:
                self._send_text("rule_pack_paths must be a list of at most 20 paths", 400)
                return
            rule_paths: list[str] = []
            for item in rule_raw:
                p = _request_path(item, "rule pack path")
                if not os.path.isfile(p) or not p.casefold().endswith(".json"):
                    self._send_text(f"rule pack must be an existing JSON file: {p}", 400)
                    return
                if os.path.getsize(p) > 2 * 1024 * 1024:
                    self._send_text(f"rule pack is larger than 2 MiB: {p}", 400)
                    return
                rule_paths.append(p)

            bool_fields = {
                "hash_stateful_files": False,
                "signature_hashes": False,
                "skip_signatures": False,
                "skip_permissions": False,
                "skip_processes": False,
                "skip_prefetch": False,
            }
            values: dict[str, bool] = {}
            for key, default in bool_fields.items():
                value = body.get(key, default)
                if not isinstance(value, bool):
                    self._send_text(f"{key} must be a boolean", 400)
                    return
                values[key] = value
            config = AuditConfig(
                root=root,
                profile=profile,
                duplicate_min_mb=dup,
                excluded_paths=tuple(exclusions),
                keep_paths=tuple(keep_paths),
                rule_pack_paths=tuple(rule_paths),
                hash_stateful_files=values["hash_stateful_files"],
                signature_hashes=True if values["signature_hashes"] else None,
                verify_signatures=False if values["skip_signatures"] else None,
                collect_path_security=False if values["skip_permissions"] else None,
                collect_processes=False if values["skip_processes"] else None,
                collect_prefetch=False if values["skip_prefetch"] else None,
            )
        except (ValueError, TypeError, OverflowError, json.JSONDecodeError) as exc:
            self._send_text(f"invalid request: {exc}", 400)
            return

        with STATE.lock:
            if STATE.running:
                self._send_text("an audit is already running", 409)
                return
            STATE.running = True
            STATE.report = None
            STATE.error = ""
            STATE.cancel_event.clear()
            STATE.progress = {"phase": "queued", "root": config.root, "profile": config.profile}

        def worker() -> None:
            def progress(p: dict) -> None:
                with STATE.lock:
                    STATE.progress = p
            try:
                report = run_audit(config, progress=progress, cancel=STATE.cancel_event.is_set)
                with STATE.lock:
                    STATE.report = report.to_dict()
                    STATE.progress = {"phase": "done", "findings": len(report.findings)}
            except (ScanCancelled, DuplicateScanCancelled):
                with STATE.lock:
                    STATE.progress = {"phase": "cancelled"}
                    STATE.error = ""
            except Exception as exc:  # UI boundary: surface error, never mutate system state.
                with STATE.lock:
                    STATE.error = f"{type(exc).__name__}: {exc}"
                    STATE.progress = {"phase": "failed"}
            finally:
                with STATE.lock:
                    STATE.running = False

        threading.Thread(target=worker, daemon=True, name="ReconSpaceAudit").start()
        self._send_json({"ok": True, "root": config.root, "profile": config.profile}, 202)


class LocalThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True


def serve(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True) -> None:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("ReconSpace UI intentionally binds only to loopback/localhost")
    try:
        server = LocalThreadingHTTPServer((host, port), Handler)
    except OSError as error:
        # Windows exclusive/reserved ports may report WSAEACCES rather than address-in-use.
        if error.errno not in {errno.EADDRINUSE, errno.EACCES} and getattr(error, "winerror", None) not in {10048, 10013}:
            raise
        server = LocalThreadingHTTPServer((host, 0), Handler)
        print(f"Port {port} is unavailable; opened ReconSpace on a free local port instead.")
    actual_host, actual_port = server.server_address[:2]
    shown_host = "127.0.0.1" if actual_host in {"0.0.0.0", "::"} else actual_host
    url = f"http://{shown_host}:{actual_port}/?token={TOKEN}"
    print("ReconSpace is running at:")
    print(url, flush=True)
    print("Audits only read. Cleaning and optimizing happen only after you select items and confirm.")
    if open_browser:
        threading.Timer(0.35, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever(poll_interval=0.4)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main() -> None:
    p = argparse.ArgumentParser(description="ReconSpace local dashboard")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--no-browser", action="store_true")
    args = p.parse_args()
    serve("127.0.0.1", args.port, not args.no_browser)


if __name__ == "__main__":
    main()
