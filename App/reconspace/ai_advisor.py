from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any

from .privacy import redact_report
from .report import format_bytes
from .windows_collectors import run_ai_cli_command

CLI_PROVIDERS: set[str] = {
    "codex",
    "codex_cli",
    "codex-cli",
    "antigravity",
    "ags",
    "antigravity_cli",
    "ags_cli",
    "antigravity-cli",
    "ags-cli",
    "gemini_cli",
    "gemini-cli",
    "claude_cli",
    "claude-cli",
    "custom_cli",
    "custom-cli",
}

ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def strip_ansi_escapes(text: str) -> str:
    """Strip ANSI terminal color and cursor control sequences from text."""
    if not text:
        return ""
    return ANSI_ESCAPE_RE.sub("", text)


@dataclass(slots=True)
class AIProviderConfig:
    provider: str = "openai"  # "openai", "anthropic", "gemini", "ollama", "heuristic", "mock", "codex", "antigravity", "ags", etc.
    api_key: str = ""
    model: str = ""
    endpoint: str = ""
    timeout_seconds: float = 180.0  # current models think before they answer
    cli_command: str = ""  # Custom executable or path (e.g. "codex", "antigravity", "ags")
    cli_args: str = ""     # Additional command line flags or overrides
    fallback_to_heuristic: bool = True  # Automatically fall back to heuristic advisor if CLI/API fails

    def is_cli_provider(self) -> bool:
        return self.provider.lower().replace("-", "_") in CLI_PROVIDERS

    def resolve_endpoint(self) -> str:
        if self.endpoint:
            return self.endpoint
        p = self.provider.lower().replace("-", "_")
        if p == "openai":
            return "https://api.openai.com/v1/chat/completions"
        if p == "anthropic":
            return "https://api.anthropic.com/v1/messages"
        if p == "gemini":
            return f"https://generativelanguage.googleapis.com/v1beta/models/{self.resolve_model()}:generateContent"
        if p == "ollama":
            return "http://localhost:11434/api/generate"
        return ""

    def resolve_model(self) -> str:
        if self.model:
            return self.model
        p = self.provider.lower().replace("-", "_")
        if p == "openai":
            return "gpt-6-luna"
        if p == "anthropic":
            return "claude-opus-5-5"
        if p == "gemini":
            return "gemini-flash-latest"
        if p == "ollama":
            return "llama3:latest"
        if p in {"codex", "codex_cli"}:
            return "codex-cli-agent"
        if p in {"antigravity", "ags", "antigravity_cli", "ags_cli"}:
            return "antigravity-agent"
        if p in {"gemini_cli"}:
            return "gemini-cli-agent"
        if p in {"claude_cli"}:
            return "claude-cli-agent"
        if p in {"custom_cli"}:
            return "custom-cli-agent"
        return "reconspace-heuristic"

    def resolve_api_key(self) -> str:
        if self.api_key:
            return self.api_key
        p = self.provider.lower().replace("-", "_")
        if p == "openai":
            return os.environ.get("OPENAI_API_KEY", "") or os.environ.get("RECONSPACE_AI_KEY", "")
        if p == "anthropic":
            return os.environ.get("ANTHROPIC_API_KEY", "") or os.environ.get("RECONSPACE_AI_KEY", "")
        if p == "gemini":
            return os.environ.get("GEMINI_API_KEY", "") or os.environ.get("RECONSPACE_AI_KEY", "")
        return os.environ.get("RECONSPACE_AI_KEY", "")


@dataclass(slots=True)
class AIRecommendation:
    id: str
    category: str  # "critical_action", "quick_win", "safety_warning", "explainer"
    title: str
    impact_reclaim_bytes: int = 0
    safety_rating: str = "high_safety"  # "high_safety", "requires_manual_review", "do_not_touch"
    summary: str = ""
    technical_detail: str = ""
    suggested_action: str = ""
    affected_paths: list[str] = field(default_factory=list)


@dataclass(slots=True)
class AIReviewResult:
    ok: bool
    provider: str
    model: str
    summary_verdict: str
    overall_score: int  # 0 - 100
    recommendations: list[AIRecommendation] = field(default_factory=list)
    critical_actions: list[AIRecommendation] = field(default_factory=list)
    quick_wins: list[AIRecommendation] = field(default_factory=list)
    safety_warnings: list[AIRecommendation] = field(default_factory=list)
    explainers: list[AIRecommendation] = field(default_factory=list)
    total_potential_reclaim_bytes: int = 0
    raw_response: str = ""
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    sanitization_summary: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


SYSTEM_PROMPT = """You are the ReconSpace AI Audit Advisor, an elite Windows systems architecture and cybersecurity auditor.
Your mission is to provide an evidence-based, transparent, and strictly safe audit review of a Windows system reconnaissance report.

Core Directives:
1. SAFETY INVARIANT: Never recommend destructive deletion of Windows system files, driver stores, or development workspaces (Docker, WSL, Python venvs, node_modules, Git repositories).
2. DISTINGUISH WITH PRECISION:
   - "critical_action": Urgent posture improvements (e.g. disabled Defender real-time protection, stale AV signatures >14 days, massive crash dumps >2 GB, unsigned persistence executables in writable paths).
   - "quick_win": Zero-risk disposable cleanup (e.g. Windows Temp, Delivery Optimization cache, WER reports, browser cache compaction, reduced hibernation switch).
   - "safety_warning": Explicit warnings of intentional tooling and sensitive environments to NEVER delete.
   - "explainer": Architectural explanations of Windows storage mechanics (e.g. Component Store WinSxS hardlinks, reduced vs full hiberfil.sys, Fast Startup, Delivery Optimization P2P).
3. STRUCTURED OUTPUT: You MUST return ONLY valid JSON matching the exact schema specified below with no surrounding conversation.

Output JSON Schema:
{
  "overall_score": <integer from 0 to 100 representing system health & storage efficiency>,
  "summary_verdict": "<concise 2-sentence executive summary of the system status>",
  "critical_actions": [
    {
      "id": "AIR-C01",
      "title": "<short title>",
      "impact_reclaim_bytes": <estimated integer bytes reclaimed or 0>,
      "safety_rating": "high_safety" | "requires_manual_review" | "do_not_touch",
      "summary": "<clear summary>",
      "technical_detail": "<technical rationale>",
      "suggested_action": "<exact copyable PowerShell / command recipe>",
      "affected_paths": ["<path1>", ...]
    }
  ],
  "quick_wins": [
    {
      "id": "AIR-Q01",
      "title": "<short title>",
      "impact_reclaim_bytes": <integer bytes>,
      "safety_rating": "high_safety",
      "summary": "<summary>",
      "technical_detail": "<detail>",
      "suggested_action": "<recipe>",
      "affected_paths": ["<path1>"]
    }
  ],
  "safety_warnings": [
    {
      "id": "AIR-S01",
      "title": "<short title>",
      "impact_reclaim_bytes": 0,
      "safety_rating": "do_not_touch",
      "summary": "<what NOT to delete and why>",
      "technical_detail": "<technical risk explanation>",
      "suggested_action": "<safeguard advice>",
      "affected_paths": ["<path1>"]
    }
  ],
  "explainers": [
    {
      "id": "AIR-E01",
      "title": "<concept title>",
      "impact_reclaim_bytes": 0,
      "safety_rating": "high_safety",
      "summary": "<educational concept summary>",
      "technical_detail": "<deep architectural context>",
      "suggested_action": "<inspection command>",
      "affected_paths": []
    }
  ]
}
"""


def _extract_collector(collectors: list[dict[str, Any]], name: str) -> dict[str, Any] | None:
    for c in collectors:
        if isinstance(c, dict) and c.get("name") == name and c.get("ok"):
            return c.get("data")
    return None


def build_condensed_audit_context(report: dict[str, Any]) -> dict[str, Any]:
    """Extract and condense high-signal telemetry from a ReconSpace report for LLM ingestion."""
    stats = report.get("stats") or {}
    reclaim = report.get("reclaim_summary") or {}
    collectors = report.get("collectors") or []
    findings = report.get("findings") or []
    applications = report.get("applications") or []
    startup = report.get("startup") or []

    # Storage & volume
    total_bytes = stats.get("filesystem_total_bytes") or 0
    free_bytes = stats.get("filesystem_free_bytes") or 0
    used_bytes = stats.get("filesystem_used_bytes") or 0
    free_pct = round((free_bytes / total_bytes * 100), 1) if total_bytes > 0 else 0

    # Memory collector
    mem = _extract_collector(collectors, "system_memory_status") or {}
    # Defender collector
    def_data = _extract_collector(collectors, "defender_status") or {}
    # Hibernation & pagefile collector
    hiber_data = _extract_collector(collectors, "hibernation_pagefile_intelligence") or {}
    # Delivery optimization collector
    do_data = _extract_collector(collectors, "delivery_optimization_status") or {}
    # Battery collector
    bat_data = _extract_collector(collectors, "battery_power_health") or {}
    # Crash dumps collector
    dumps_data = _extract_collector(collectors, "crash_dumps_inventory") or {}
    # Recycle bin collector
    rb_data = _extract_collector(collectors, "recycle_bin_metrics") or {}
    # Orphaned app data
    orphans = _extract_collector(collectors, "orphaned_app_data") or {}
    # Network adapters
    net_data = _extract_collector(collectors, "network_adapters_telemetry") or {}
    # Windows update cache
    wu_data = _extract_collector(collectors, "windows_update_cache") or {}
    # Drive media types & seek penalty
    drive_media = _extract_collector(collectors, "drive_media_types") or {}
    # WSL / Docker VHDX
    wsl_vhdx = _extract_collector(collectors, "wsl_docker_vhdx") or {}
    # Cloud sync residue
    cloud_sync = _extract_collector(collectors, "cloud_sync_residue") or {}
    # Legacy package stores
    pkg_stores = _extract_collector(collectors, "legacy_package_stores") or {}
    # App installer correlations
    installers_data = _extract_collector(collectors, "app_installer_correlations") or {}
    # Archive correlations
    archives_data = _extract_collector(collectors, "archive_directory_correlations") or {}
    # Ephemeral dev builds
    dev_builds_data = _extract_collector(collectors, "ephemeral_dev_builds") or {}

    # Top findings condensed (max 40)
    top_findings = []
    for f in findings[:40]:
        if isinstance(f, dict):
            top_findings.append({
                "title": f.get("title", ""),
                "size_bytes": f.get("size_bytes", 0),
                "category": f.get("category", ""),
                "disposition": f.get("disposition", ""),
                "risk": f.get("risk", ""),
                "path": f.get("path", "")[:500],
                "why_it_exists": f.get("why_it_exists", "")[:240],
            })

    # High-risk startup or unsigned persistence targets
    risky_startup = [
        {"name": s.get("name"), "command": str(s.get("command"))[:100], "reason": s.get("reason")}
        for s in startup[:10] if isinstance(s, dict) and s.get("risk_hint")
    ]

    context = {
        "scan_root": stats.get("root", "C:\\"),
        "scan_profile": report.get("profile", "deep"),
        "storage": {
            "total_bytes": total_bytes,
            "free_bytes": free_bytes,
            "used_bytes": used_bytes,
            "free_percentage": free_pct,
            "reclaim_candidates_total_bytes": reclaim.get("reclaim_candidates_total_bytes", 0),
            "safe_cleanup_bytes": reclaim.get("safe_cleanup_bytes", 0),
            "manual_review_bytes": reclaim.get("manual_review_bytes", 0),
            "duplicate_reclaim_bytes": reclaim.get("duplicate_reclaim_bytes", 0),
        },
        "performance": {
            "ram_load_pct": mem.get("memory_load_pct"),
            "total_ram_bytes": mem.get("total_physical_bytes"),
            "avail_ram_bytes": mem.get("available_physical_bytes"),
            "total_pagefile_bytes": mem.get("total_pagefile_bytes"),
            "top_processes_count": len(report.get("processes") or []),
            "startup_items_count": len(startup),
            "risky_startup_items": risky_startup,
        },
        "protection": {
            "defender_realtime": (def_data.get("Status") or {}).get("RealTimeProtectionEnabled"),
            "defender_signature_age_days": (def_data.get("Status") or {}).get("AntivirusSignatureAge"),
            "active_threats_count": len(def_data.get("Threats") or []),
        },
        "windows_internals": {
            "hibernation": {
                "exists": hiber_data.get("hiberfil_exists", False),
                "size_bytes": hiber_data.get("hiberfil_bytes", 0),
                "mode": hiber_data.get("hiber_file_type", "unknown"),
                "potential_reduced_savings_bytes": hiber_data.get("potential_reduced_savings_bytes", 0),
            },
            "pagefile_bytes": hiber_data.get("pagefile_bytes", 0),
            "swapfile_bytes": hiber_data.get("swapfile_bytes", 0),
            "delivery_optimization": {
                "cache_size_bytes": do_data.get("cache_size_bytes", 0),
                "bytes_uploaded_to_peers": do_data.get("bytes_uploaded_to_peers", 0),
                "download_mode": do_data.get("download_mode", "Default"),
            },
            "crash_dumps": {
                "count": dumps_data.get("total_dumps_count", 0),
                "size_bytes": dumps_data.get("total_size_bytes", 0),
            },
            "recycle_bin": {
                "count": rb_data.get("item_count", 0),
                "size_bytes": rb_data.get("total_size_bytes", 0),
            },
            "orphaned_appdata": {
                "count": len(orphans.get("orphaned_directories", [])) if isinstance(orphans, dict) else 0,
                "reclaimable_bytes": orphans.get("total_reclaimable_bytes", 0) if isinstance(orphans, dict) else 0,
            },
            "battery": bat_data,
            "network": {
                "active_adapters": net_data.get("active_adapters_count", 0),
                "total_adapters": net_data.get("total_adapters_count", 0),
            },
            "windows_update": {
                "download_bytes": wu_data.get("software_distribution_download_bytes", 0),
                "datastore_bytes": wu_data.get("software_distribution_datastore_bytes", 0),
            },
            "drive_media": drive_media,
            "wsl_vhdx": wsl_vhdx,
            "cloud_sync": cloud_sync,
            "package_stores": pkg_stores,
            "installer_correlations": installers_data,
            "archive_correlations": archives_data,
            "dev_builds": dev_builds_data,
        },
        "top_findings": top_findings,
        "installed_applications_count": len(applications),
    }
    return context


def build_advisor_prompt(report: dict[str, Any], redact: bool = True) -> tuple[str, str, dict[str, Any]]:
    """Build system and user prompts, optionally applying automatic report redaction."""
    sanitization_summary = {"redacted": False, "rules_applied": 0}
    working_report = report
    if redact:
        redacted = redact_report(report)
        working_report = redacted
        sanitization_summary = {
            "redacted": True,
            "rules_applied": (redacted.get("privacy_redaction_summary") or {}).get("replacement_rules_applied", 0),
        }

    condensed = build_condensed_audit_context(working_report)
    user_prompt = (
        "Here is the sanitized Windows reconnaissance audit data. Analyze the telemetry and return your structured recommendations JSON:\n\n"
        f"```json\n{json.dumps(condensed, indent=2, ensure_ascii=False)}\n```"
    )
    return SYSTEM_PROMPT, user_prompt, sanitization_summary


def _clean_json_text(text: str) -> str:
    """Strip markdown code fences and whitespace from LLM text."""
    s = strip_ansi_escapes(text).strip()
    match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", s)
    if match:
        return match.group(1).strip()
    return s


def _extract_json_object(text: str) -> dict[str, Any] | None:
    """Attempt to find and parse a valid JSON object within text, including fenced blocks or substrings."""
    if not text or not text.strip():
        return None
    cleaned = _clean_json_text(text)
    try:
        data = json.loads(cleaned)
        if isinstance(data, dict):
            return data
    except Exception:
        pass

    # Search for candidate JSON object from first { to last }
    first_brace = cleaned.find("{")
    last_brace = cleaned.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        candidate = cleaned[first_brace : last_brace + 1]
        try:
            data = json.loads(candidate)
            if isinstance(data, dict):
                return data
        except Exception:
            pass

    return None


def generate_heuristic_review(report: dict[str, Any]) -> AIReviewResult:
    """Deterministic, offline, zero-network rule-based AI review fallback."""
    condensed = build_condensed_audit_context(report)
    storage = condensed["storage"]
    perf = condensed["performance"]
    prot = condensed["protection"]
    internals = condensed["windows_internals"]

    crit: list[AIRecommendation] = []
    quick: list[AIRecommendation] = []
    warns: list[AIRecommendation] = []
    expls: list[AIRecommendation] = []

    # Score starting point
    score = 95

    # 1. Protection checks
    if prot.get("defender_realtime") is False:
        score -= 25
        crit.append(AIRecommendation(
            id="AIR-C01",
            category="critical_action",
            title="Microsoft Defender Real-Time Protection is Disabled",
            impact_reclaim_bytes=0,
            safety_rating="high_safety",
            summary="Real-time antivirus scanning is currently inactive, exposing the system to zero-day file execution threats.",
            technical_detail="Get-MpComputerStatus reports RealTimeProtectionEnabled=False. Active persistence targets or downloaded executables will not be inspected on access.",
            suggested_action="Set-MpPreference -DisableRealtimeMonitoring $false",
            affected_paths=["C:\\Windows\\System32\\SecurityHealthSystray.exe"],
        ))

    sig_age = prot.get("defender_signature_age_days")
    if sig_age is not None and sig_age > 7:
        score -= 10
        crit.append(AIRecommendation(
            id="AIR-C02",
            category="critical_action",
            title=f"Antivirus Signatures Outdated ({sig_age} Days Old)",
            impact_reclaim_bytes=0,
            safety_rating="high_safety",
            summary="Defender definition updates have fallen behind official Microsoft telemetry.",
            technical_detail=f"Signatures are {sig_age} days old. Modern ransomware strains evade definitions older than 48 hours.",
            suggested_action='Update-MpSignature; "Signatures updated"',
            affected_paths=[],
        ))

    # 2. Crash dumps check
    dumps = internals.get("crash_dumps", {})
    dump_bytes = dumps.get("size_bytes", 0)
    dump_count = dumps.get("count", 0)
    if dump_bytes > 500 * 1024 * 1024:
        score -= 5
        crit.append(AIRecommendation(
            id="AIR-C03",
            category="critical_action",
            title=f"Substantial Crash Dump Storage ({format_bytes(dump_bytes)})",
            impact_reclaim_bytes=dump_bytes,
            safety_rating="high_safety",
            summary=f"Discovered {dump_count} memory or user crash dumps holding {format_bytes(dump_bytes)} of dead data.",
            technical_detail="Crash dumps (MEMORY.DMP and %LocalAppData%\\CrashDumps) preserve state at failure time and are not required once diagnosis is concluded.",
            suggested_action="Get-ChildItem -Path '$env:LOCALAPPDATA\\CrashDumps', '$env:SystemRoot\\Minidump' -Filter *.dmp -ErrorAction SilentlyContinue | Select-Object FullName, Length",
            affected_paths=["%LOCALAPPDATA%\\CrashDumps", "%SystemRoot%\\MEMORY.DMP"],
        ))
    elif dump_bytes > 0:
        quick.append(AIRecommendation(
            id="AIR-Q01",
            category="quick_win",
            title=f"Purge Windows Error Reporting Crash Dumps ({format_bytes(dump_bytes)})",
            impact_reclaim_bytes=dump_bytes,
            safety_rating="high_safety",
            summary=f"{dump_count} localized crash dumps can be safely reclaimed.",
            technical_detail="Dumps in %LocalAppData%\\CrashDumps are purely forensic snapshots.",
            suggested_action="Get-ChildItem -Path '$env:LOCALAPPDATA\\CrashDumps' -Filter *.dmp -ErrorAction SilentlyContinue | Select-Object FullName, Length",
            affected_paths=["%LOCALAPPDATA%\\CrashDumps"],
        ))

    # 3. Hibernation Sizing Intelligence (Dism++ style)
    hiber = internals.get("hibernation", {})
    hiber_bytes = hiber.get("size_bytes", 0)
    hiber_mode = hiber.get("mode", "unknown")
    pot_savings = hiber.get("potential_reduced_savings_bytes", 0)
    if hiber.get("exists") and hiber_mode == "full" and pot_savings > 1024 * 1024 * 1024:
        quick.append(AIRecommendation(
            id="AIR-Q02",
            category="quick_win",
            title=f"Switch Hibernation to Reduced Mode (Save {format_bytes(pot_savings)})",
            impact_reclaim_bytes=pot_savings,
            safety_rating="high_safety",
            summary=f"Full hibernation file uses {format_bytes(hiber_bytes)}. Switching to reduced keeps Fast Startup while saving ~50% disk space.",
            technical_detail="Windows reduced hibernation stores only the kernel context necessary for Fast Startup, freeing 50% of the RAM-equivalent file size on C:\\.",
            suggested_action="powercfg.exe /hibernate /type reduced",
            affected_paths=["C:\\hiberfil.sys"],
        ))

    # 4. Delivery Optimization Cache (Glances / Dism++ style)
    do_data = internals.get("delivery_optimization", {})
    do_bytes = do_data.get("cache_size_bytes", 0)
    do_uploads = do_data.get("bytes_uploaded_to_peers", 0)
    if do_bytes > 500 * 1024 * 1024:
        quick.append(AIRecommendation(
            id="AIR-Q03",
            category="quick_win",
            title=f"Clear Delivery Optimization Cache ({format_bytes(do_bytes)})",
            impact_reclaim_bytes=do_bytes,
            safety_rating="high_safety",
            summary=f"Windows Update peer cache contains {format_bytes(do_bytes)} of downloaded packages.",
            technical_detail="Delivery Optimization stores cumulative updates for local/internet sharing. Once updates are installed, this cache is safe to purge.",
            suggested_action="Delete-DeliveryOptimizationCache",
            affected_paths=["C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache"],
        ))
    if do_uploads > 1024 * 1024 * 1024:
        quick.append(AIRecommendation(
            id="AIR-Q04",
            category="quick_win",
            title=f"Restrict P2P Delivery Uploads ({format_bytes(do_uploads)} Uploaded)",
            impact_reclaim_bytes=0,
            safety_rating="high_safety",
            summary="Delivery Optimization is uploading updates to external peers, consuming background upload bandwidth.",
            technical_detail="DODownloadMode allows P2P peering across the Internet. Restricting it to LAN or HTTP-only prevents background ISP data leakage.",
            suggested_action="Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization' -Name DODownloadMode -Value 1 -Type DWord",
            affected_paths=[],
        ))

    # 5. Recycle Bin (PrivaZer style)
    rb = internals.get("recycle_bin", {})
    rb_bytes = rb.get("size_bytes", 0)
    rb_items = rb.get("count", 0)
    if rb_bytes > 200 * 1024 * 1024:
        quick.append(AIRecommendation(
            id="AIR-Q05",
            category="quick_win",
            title=f"Empty Recycle Bin ({format_bytes(rb_bytes)}, {rb_items} Items)",
            impact_reclaim_bytes=rb_bytes,
            safety_rating="high_safety",
            summary=f"The Recycle Bin is currently holding {rb_items} deleted files consuming {format_bytes(rb_bytes)}.",
            technical_detail="Files in $Recycle.Bin occupy disk blocks on the respective volume until explicitly purged.",
            suggested_action="Get-ChildItem -Path 'C:\\$Recycle.Bin' -Force -Recurse -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum",
            affected_paths=["C:\\$Recycle.Bin"],
        ))

    # 6. Orphaned AppData leftovers (BCUninstaller style)
    orph = internals.get("orphaned_appdata", {})
    orph_bytes = orph.get("reclaimable_bytes", 0)
    orph_count = orph.get("count", 0)
    if orph_count > 0:
        quick.append(AIRecommendation(
            id="AIR-Q06",
            category="quick_win",
            title=f"Review Orphaned AppData Leftovers ({orph_count} Folders, {format_bytes(orph_bytes)})",
            impact_reclaim_bytes=orph_bytes,
            safety_rating="requires_manual_review",
            summary=f"BCUninstaller token heuristics identified {orph_count} residual folders left behind by uninstalled software.",
            technical_detail="These directories in %LocalAppData% or %AppData% have no corresponding registered uninstaller or running process, and have been untouched for over 14 days.",
            suggested_action="# Review paths in ReconSpace Applications Hub before safe manual removal",
            affected_paths=[],
        ))

    # 7. WSL2 / Docker Virtual Disk Compaction
    wsl_info = internals.get("wsl_vhdx", {})
    vhdx_bytes = wsl_info.get("total_vhdx_bytes", 0)
    vhdx_items = wsl_info.get("items", [])
    if vhdx_bytes > 4 * 1024 * 1024 * 1024:
        compaction_est = int(vhdx_bytes * 0.4)
        crit.append(AIRecommendation(
            id="AIR-C04",
            category="critical_action",
            title=f"WSL2 & Docker VHDX Compaction Needed ({format_bytes(vhdx_bytes)})",
            impact_reclaim_bytes=compaction_est,
            safety_rating="requires_manual_review",
            summary=f"WSL2 / Docker virtual disks have expanded to {format_bytes(vhdx_bytes)}. They never shrink automatically on container deletion.",
            technical_detail="WSL2 dynamic VHDX disks expand as data is written. When Docker removes containers/images, the guest filesystem marks blocks free, but the host VHDX retains peak size until compacted.",
            suggested_action="wsl --shutdown; Optimize-VHD -Path (Get-ChildItem -Path $env:LOCALAPPDATA\\Docker\\wsl\\disk\\*.vhdx).FullName -Mode Full",
            affected_paths=[item.get("path", "") for item in vhdx_items if item.get("path")],
        ))

    # 8. Cloud Sync Residue Purge
    csync = internals.get("cloud_sync", {})
    csync_bytes = csync.get("total_bytes", 0)
    csync_files = csync.get("total_files", 0)
    if csync_bytes > 10 * 1024 * 1024:
        quick.append(AIRecommendation(
            id="AIR-Q07",
            category="quick_win",
            title=f"Purge Orphaned Cloud Sync Fragments ({format_bytes(csync_bytes)}, {csync_files:,} Files)",
            impact_reclaim_bytes=csync_bytes,
            safety_rating="high_safety",
            summary=f"Discovered {csync_files:,} abandoned upload chunk fragments from interrupted cloud synchronization.",
            technical_detail="Google Drive (.tmp.driveupload) and Dropbox (.dropbox.cache) leave orphaned chunk trees. On mechanical HDDs, tens of thousands of fragmented chunks degrade filesystem MFT responsiveness.",
            suggested_action="# Purge stale upload chunk directories when sync client is idle",
            affected_paths=[it.get("path", "") for it in csync.get("items", []) if it.get("path")],
        ))

    # 9. Legacy Package Stores
    pstores = internals.get("package_stores", {})
    pstores_bytes = pstores.get("obsolete_bytes_total", 0)
    pstores_files = pstores.get("obsolete_files_total", 0)
    if pstores_bytes > 20 * 1024 * 1024:
        quick.append(AIRecommendation(
            id="AIR-Q08",
            category="quick_win",
            title=f"Purge Superseded Package Manager Stores ({format_bytes(pstores_bytes)}, {pstores_files:,} Files)",
            impact_reclaim_bytes=pstores_bytes,
            safety_rating="high_safety",
            summary=f"Older package manager schemas (e.g., .pnpm-store v3/v10) hold {format_bytes(pstores_bytes)} of superseded package files.",
            technical_detail="Package managers update their on-disk storage layout across major releases. The current active store schema is preserved while obsolete directories can be safely purged.",
            suggested_action="# Purge obsolete .pnpm-store version directories; keep active v11",
            affected_paths=[s.get("path", "") for s in pstores.get("stores", []) if s.get("safe_to_clean")],
        ))

    # 10. Redundant Standalone Installers
    insts = internals.get("installer_correlations", {})
    inst_bytes = insts.get("reclaimable_bytes", 0)
    if inst_bytes > 50 * 1024 * 1024:
        quick.append(AIRecommendation(
            id="AIR-Q09",
            category="quick_win",
            title=f"Purge Redundant Standalone Installers ({format_bytes(inst_bytes)})",
            impact_reclaim_bytes=inst_bytes,
            safety_rating="high_safety",
            summary="Identified standalone .exe/.msi setup kits for software that is already installed on this machine.",
            technical_detail="Registry inspection confirmed matching applications are registered and active. Standalone installation files in downloads or soft directories are safe to delete.",
            suggested_action="# Review and delete matching installer executables in Downloads/Soft Installed",
            affected_paths=[m.get("installer_path", "") for m in insts.get("matches", []) if m.get("installer_path")],
        ))

    # 7. Safety Warnings (Developer workspace guards)
    warns.append(AIRecommendation(
        id="AIR-S01",
        category="safety_warning",
        title="Developer Workspaces & Package Caches Protected",
        impact_reclaim_bytes=0,
        safety_rating="do_not_touch",
        summary="ReconSpace strictly protects WSL distros, Docker images, Python virtual environments, and node_modules from automated deletion.",
        technical_detail="Conventional cleaners corrupt build tooling by treating node_modules or .venv as temporary caches. These are essential project dependencies and must only be pruned via language package managers (e.g. `npm prune`, `pip cache purge`).",
        suggested_action="# Do not run blanket cleaners on developer project folders",
        affected_paths=[],
    ))
    warns.append(AIRecommendation(
        id="AIR-S02",
        category="safety_warning",
        title="Windows Servicing Component Store (WinSxS) Invariant",
        impact_reclaim_bytes=0,
        safety_rating="do_not_touch",
        summary="Never delete files directly from C:\\Windows\\WinSxS.",
        technical_detail="WinSxS utilizes NTFS hardlinks. Direct deletion corrupts the Windows component store and prevents future security updates. Use only official DISM tooling.",
        suggested_action="dism.exe /Online /Cleanup-Image /AnalyzeComponentStore",
        affected_paths=["C:\\Windows\\WinSxS"],
    ))
    warns.append(AIRecommendation(
        id="AIR-S03",
        category="safety_warning",
        title="Cybersecurity Tooling & Penetration Testing Labs Protected (Tier 3)",
        impact_reclaim_bytes=0,
        safety_rating="do_not_touch",
        summary="Protected intentional tooling: Kali VM, Burp Suite, Wireshark, Metasploit, Wazuh SIEM, and PGP keys are strictly preserved.",
        technical_detail="Security frameworks, wordlists, packet captures, and vulnerability testing environments are classified as Tier 3 Intentional Tooling and never flagged as junk.",
        suggested_action="# Protected security tooling: keep safe from automated cleanup",
        affected_paths=[],
    ))

    # 8. Explainers
    expls.append(AIRecommendation(
        id="AIR-E01",
        category="explainer",
        title="NTFS Hardlinks & The WinSxS Size Illusion",
        impact_reclaim_bytes=0,
        safety_rating="high_safety",
        summary="Why Windows Explorer reports WinSxS as 10-20 GB when actual unique disk allocation is far smaller.",
        technical_detail="Files in C:\\Windows\\System32 are hardlink pointers sharing the same MFT record as C:\\Windows\\WinSxS. Standard file traversals sum every pointer, creating double-counting illusions. ReconSpace deduplicates hardlinks cryptographically to display true allocated bytes.",
        suggested_action="fsutil.exe hardlink list C:\\Windows\\System32\\ntdll.dll",
        affected_paths=["C:\\Windows\\WinSxS", "C:\\Windows\\System32"],
    ))
    expls.append(AIRecommendation(
        id="AIR-E02",
        category="explainer",
        title="Windows Memory Pressure vs Working Set Allocation",
        impact_reclaim_bytes=0,
        safety_rating="high_safety",
        summary="Understanding physical RAM utilization and committed pagefile dynamics on modern Windows 10/11.",
        technical_detail="Windows aggressively caches standby memory to accelerate app launching. High standby memory is normal and healthy; high committed pagefile pressure is what causes disk thrashing.",
        suggested_action="Get-CimInstance Win32_PageFileUsage",
        affected_paths=[],
    ))

    dmedia = internals.get("drive_media", {})
    if dmedia.get("root_is_mechanical"):
        speed = dmedia.get("root_spindle_speed") or 5400
        penalty = dmedia.get("root_seek_penalty_factor") or 4.0
        expls.append(AIRecommendation(
            id="AIR-E03",
            category="explainer",
            title=f"5400 RPM Spindle Latency & High File-Count Seek Penalty (~{penalty}x)",
            impact_reclaim_bytes=0,
            safety_rating="high_safety",
            summary=f"Drive {dmedia.get('root_drive', 'T:')} is a mechanical SATA HDD ({speed} RPM). File count matters more than byte count.",
            technical_detail="Rotational hard drives have 10-15 ms mechanical head seek times. Accumulating over 50,000 files in build caches (.pnpm-store) or cloud sync folders (.tmp.driveupload) creates severe MFT fragmentation and system stalls. Purging high file count folders restores responsiveness.",
            suggested_action="# Prioritize clearing fragmented file trees over large single video/ISO files",
            affected_paths=[],
        ))

    # Calculate wellness score
    free_pct = storage.get("free_percentage", 100)
    if free_pct < 10:
        score -= 20
    elif free_pct < 20:
        score -= 10

    ram_load = perf.get("ram_load_pct")
    if ram_load and ram_load > 85:
        score -= 10

    score = max(10, min(100, score))
    total_reclaim = sum(r.impact_reclaim_bytes for r in (crit + quick))

    verdict = (
        f"System health score is {score}/100 with {format_bytes(total_reclaim)} in safe, actionable reclamation opportunities. "
        f"Storage free space is {free_pct}% with {len(crit)} critical action(s) and {len(quick)} quick win(s) identified."
    )

    all_recs = crit + quick + warns + expls

    return AIReviewResult(
        ok=True,
        provider="heuristic",
        model="reconspace-heuristic-advisor-v1",
        summary_verdict=verdict,
        overall_score=score,
        recommendations=all_recs,
        critical_actions=crit,
        quick_wins=quick,
        safety_warnings=warns,
        explainers=expls,
        total_potential_reclaim_bytes=total_reclaim,
        raw_response="",
        sanitization_summary={"redacted": True, "rules_applied": 0, "offline_heuristic": True},
    )


def _parse_ai_json_response(
    data: dict[str, Any],
    provider: str,
    model: str,
    raw_text: str,
    sanitization_summary: dict[str, Any],
    prompt_tokens: int | None = None,
    completion_tokens: int | None = None,
) -> AIReviewResult:
    """Parse structured JSON from an LLM into an AIReviewResult."""
    score = int(data.get("overall_score") or 85)
    score = max(0, min(100, score))
    verdict = str(data.get("summary_verdict") or "Audit review completed successfully.")

    def parse_items(items_raw: Any, category: str) -> list[AIRecommendation]:
        if not isinstance(items_raw, list):
            return []
        recs = []
        for idx, item in enumerate(items_raw, 1):
            if not isinstance(item, dict):
                continue
            item_id = str(item.get("id") or f"AIR-{category[:1].upper()}{idx:02d}")
            title = str(item.get("title") or "Recommendation")
            impact = int(item.get("impact_reclaim_bytes") or 0)
            safety = str(item.get("safety_rating") or "high_safety")
            if safety not in {"high_safety", "requires_manual_review", "do_not_touch"}:
                safety = "high_safety"
            summary = str(item.get("summary") or "")
            technical = str(item.get("technical_detail") or "")
            suggested = str(item.get("suggested_action") or "")
            paths = [str(p) for p in (item.get("affected_paths") or []) if isinstance(p, str)]
            recs.append(AIRecommendation(
                id=item_id,
                category=category,
                title=title,
                impact_reclaim_bytes=impact,
                safety_rating=safety,
                summary=summary,
                technical_detail=technical,
                suggested_action=suggested,
                affected_paths=paths,
            ))
        return recs

    crit = parse_items(data.get("critical_actions"), "critical_action")
    quick = parse_items(data.get("quick_wins"), "quick_win")
    warns = parse_items(data.get("safety_warnings"), "safety_warning")
    expls = parse_items(data.get("explainers"), "explainer")

    all_recs = crit + quick + warns + expls
    total_reclaim = sum(r.impact_reclaim_bytes for r in (crit + quick))

    return AIReviewResult(
        ok=True,
        provider=provider,
        model=model,
        summary_verdict=verdict,
        overall_score=score,
        recommendations=all_recs,
        critical_actions=crit,
        quick_wins=quick,
        safety_warnings=warns,
        explainers=expls,
        total_potential_reclaim_bytes=total_reclaim,
        raw_response=raw_text,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        sanitization_summary=sanitization_summary,
    )


def find_cli_executable(provider: str, custom_command: str = "") -> str | None:
    """Resolve local path to an AI CLI tool (Codex, Antigravity/AGS, Gemini, Claude, or custom)."""
    p = provider.lower().replace("-", "_")
    if custom_command:
        direct = os.path.expandvars(os.path.expanduser(custom_command.strip()))
        if os.path.isabs(direct) and os.path.isfile(direct):
            return direct
        found = shutil.which(direct)
        if found:
            return found
        return direct

    candidates: list[str] = []
    if p in {"codex", "codex_cli"}:
        for name in ("codex", "codex.exe", "codex.cmd"):
            w = shutil.which(name)
            if w:
                return w
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            candidates.append(os.path.join(local_app, "Programs", "OpenAI", "Codex", "bin", "codex.exe"))
        candidates.append(os.path.expanduser("~/.codex/bin/codex.exe"))

    elif p in {"antigravity", "ags", "antigravity_cli", "ags_cli"}:
        for name in ("ags", "ags.cmd", "ags.exe", "antigravity", "antigravity.cmd", "antigravity.exe"):
            w = shutil.which(name)
            if w:
                return w
        candidates.append(r"T:\Soft Installed\Antigravity\bin\antigravity.cmd")
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            candidates.append(os.path.join(local_app, "Programs", "Antigravity IDE", "bin", "antigravity.cmd"))
            candidates.append(os.path.join(local_app, "Programs", "Antigravity", "bin", "antigravity.cmd"))
        prog_files = os.environ.get("ProgramFiles", "")
        if prog_files:
            candidates.append(os.path.join(prog_files, "Antigravity", "bin", "antigravity.cmd"))
            candidates.append(os.path.join(prog_files, "Antigravity IDE", "bin", "antigravity.cmd"))

    elif p in {"gemini_cli"}:
        for name in ("gemini", "gemini.cmd", "gemini.bat", "gemini.exe"):
            w = shutil.which(name)
            if w:
                return w
        app_data = os.environ.get("APPDATA", "")
        if app_data:
            candidates.append(os.path.join(app_data, "npm", "gemini.cmd"))
            candidates.append(os.path.join(app_data, "npm", "gemini.bat"))

    elif p in {"claude_cli"}:
        for name in ("claude", "claude.cmd", "claude.exe"):
            w = shutil.which(name)
            if w:
                return w
        app_data = os.environ.get("APPDATA", "")
        if app_data:
            candidates.append(os.path.join(app_data, "npm", "claude.cmd"))

    for c in candidates:
        if c and os.path.isfile(c):
            return c

    return shutil.which(provider)


def detect_available_clis() -> list[dict[str, Any]]:
    """Scan and probe local machine for installed AI CLI tools."""
    entries = []

    # 1. Antigravity / AGS CLI
    ag_path = find_cli_executable("antigravity")
    entries.append({
        "id": "antigravity",
        "name": "Antigravity / AGS CLI",
        "available": bool(ag_path and os.path.isfile(ag_path)),
        "path": ag_path or "",
        "description": "Antigravity suite AI assistant CLI (uses local session, no extra API key required)",
    })

    # 2. OpenAI Codex CLI
    codex_path = find_cli_executable("codex")
    entries.append({
        "id": "codex",
        "name": "Codex CLI",
        "available": bool(codex_path and os.path.isfile(codex_path)),
        "path": codex_path or "",
        "description": "OpenAI Codex CLI agent (uses existing login/auth, no API key required)",
    })

    # 3. Google Gemini CLI
    gemini_path = find_cli_executable("gemini_cli")
    entries.append({
        "id": "gemini_cli",
        "name": "Gemini CLI",
        "available": bool(gemini_path and os.path.isfile(gemini_path)),
        "path": gemini_path or "",
        "description": "Google Gemini CLI developer tool (uses local login session)",
    })

    # 4. Anthropic Claude CLI
    claude_path = find_cli_executable("claude_cli")
    entries.append({
        "id": "claude_cli",
        "name": "Claude CLI",
        "available": bool(claude_path and os.path.isfile(claude_path)),
        "path": claude_path or "",
        "description": "Anthropic Claude Code CLI (uses local auth session)",
    })

    # 5. Ollama Local LLM
    ollama_path = shutil.which("ollama")
    entries.append({
        "id": "ollama",
        "name": "Ollama (Local LLM)",
        "available": bool(ollama_path and os.path.isfile(ollama_path)),
        "path": ollama_path or "",
        "description": "Local offline neural network models (Llama 3, Mistral, Phi-3)",
    })

    return entries


def _clean_cli_error_message(stderr: str, stdout: str, returncode: int) -> str:
    """Extract informative error text from CLI stderr/stdout, stripping metadata banners."""
    combined = (strip_ansi_escapes(stderr).strip() + "\n" + strip_ansi_escapes(stdout).strip()).strip()
    if not combined:
        return f"Process exited with code {returncode}"
    lines = [line.strip() for line in combined.splitlines() if line.strip()]
    meaningful = [
        l for l in lines
        if not re.match(r"^[-=~#*]{3,}$", l)
        and not any(l.lower().startswith(p) for p in (
            "workdir:", "model:", "provider:", "approval:", "sandbox:",
            "reasoning effort:", "reasoning summaries:", "session id:",
            "reading additional input", "reading from stdin",
        ))
    ]
    if meaningful:
        err_lines = [l for l in meaningful if re.search(r"\b(error|fatal|fail|denied|unauthorized|invalid|not found|login|auth|exception|timed out)\b", l, re.I)]
        if err_lines:
            return " ".join(err_lines[-3:])[:240]
        return " ".join(meaningful[-3:])[:240]
    return lines[-1][:240]


def _parse_markdown_ai_response(
    text: str,
    provider: str,
    model: str,
    sanitization_summary: dict[str, Any],
    report: dict[str, Any] | None = None,
) -> AIReviewResult:
    """Parse human-readable Markdown or free-form text advice from an AI model into AIReviewResult."""
    clean_text = strip_ansi_escapes(text).strip()
    if not clean_text:
        return AIReviewResult(
            ok=False,
            provider=provider,
            model=model,
            summary_verdict="Empty AI response",
            overall_score=0,
            error="CLI returned empty output",
        )

    score = 85
    score_match = re.search(r"(?:overall\s*score|health\s*score|wellness\s*score|score)[:\s]+([0-9]{1,3})(?:/100)?", clean_text, re.IGNORECASE)
    if score_match:
        try:
            score = max(0, min(100, int(score_match.group(1))))
        except Exception:
            pass

    verdict = ""
    verdict_match = re.search(r"(?:##\s*Executive Summary|Summary|Verdict)[:\s]*\n+>*\s*([^\n#]+)", clean_text, re.IGNORECASE)
    if verdict_match:
        verdict = verdict_match.group(1).strip()
    else:
        for line in clean_text.splitlines():
            line_s = line.strip().lstrip("#").lstrip(">").strip()
            if line_s and len(line_s) > 20 and not line_s.lower().startswith(("reading from stdin", "antigravity", "openai codex")):
                verdict = line_s[:250]
                break
    if not verdict:
        verdict = "AI Advisor completed audit review with tailored recommendations."

    crit: list[AIRecommendation] = []
    quick: list[AIRecommendation] = []
    warns: list[AIRecommendation] = []
    expls: list[AIRecommendation] = []

    current_cat = "explainer"
    for line in clean_text.splitlines():
        line_lower = line.lower()
        if "critical action" in line_lower:
            current_cat = "critical_action"
        elif "quick win" in line_lower:
            current_cat = "quick_win"
        elif "safety warning" in line_lower:
            current_cat = "safety_warning"
        elif "explainer" in line_lower or "architecture" in line_lower:
            current_cat = "explainer"

        item_match = re.match(r"^(?:###\s*\[?([A-Za-z0-9_-]+)\]?\s*|[-*]\s*[*_]*)(.+)", line)
        if item_match:
            item_title = item_match.group(2).strip(" *#_:")
            if len(item_title) > 5 and not item_title.lower().startswith(("safety rating", "summary", "technical", "action", "powershell", "affected")):
                rec = AIRecommendation(
                    id=f"AIR-CLI{len(crit + quick + warns + expls) + 1:02d}",
                    category=current_cat,
                    title=item_title[:100],
                    summary=item_title,
                    safety_rating="do_not_touch" if current_cat == "safety_warning" else "high_safety",
                    technical_detail=line.strip(),
                )
                if current_cat == "critical_action":
                    crit.append(rec)
                elif current_cat == "quick_win":
                    quick.append(rec)
                elif current_cat == "safety_warning":
                    warns.append(rec)
                else:
                    expls.append(rec)

    all_recs = crit + quick + warns + expls
    if not all_recs:
        is_error_like = bool(re.search(r"^(error|fatal|fail|warning|usage|reading from stdin):", clean_text, re.I)) or len(clean_text) < 40
        if is_error_like:
            return AIReviewResult(
                ok=False,
                provider=provider,
                model=model,
                summary_verdict="Invalid AI CLI output",
                overall_score=0,
                error=clean_text[:250],
                raw_response=clean_text,
                sanitization_summary=sanitization_summary,
            )
        all_recs.append(AIRecommendation(
            id="AIR-CLI01",
            category="explainer",
            title="AI Systems Audit Advisory",
            summary=verdict,
            technical_detail=clean_text[:4000],
            suggested_action="",
        ))
        expls.append(all_recs[0])

    total_reclaim = sum(r.impact_reclaim_bytes for r in (crit + quick))

    return AIReviewResult(
        ok=True,
        provider=provider,
        model=model,
        summary_verdict=verdict,
        overall_score=score,
        recommendations=all_recs,
        critical_actions=crit,
        quick_wins=quick,
        safety_warnings=warns,
        explainers=expls,
        total_potential_reclaim_bytes=total_reclaim,
        raw_response=clean_text,
        sanitization_summary=sanitization_summary,
    )


def query_cli_advisor(report: dict[str, Any], config: AIProviderConfig, redact: bool = True) -> AIReviewResult:
    """Execute AI audit review through a local agent CLI (Codex, Antigravity/AGS, Gemini, Claude, or custom)."""
    provider = config.provider.lower().replace("-", "_")
    system_prompt, user_prompt, sanitization_summary = build_advisor_prompt(report, redact=redact)
    combined_prompt = f"{system_prompt}\n\n{user_prompt}"

    exe = find_cli_executable(provider, config.cli_command)
    model = config.resolve_model()

    if not exe:
        if config.fallback_to_heuristic:
            heuristic = generate_heuristic_review(report)
            heuristic.sanitization_summary["note"] = f"CLI executable for '{config.provider}' was not found. Fallen back to built-in offline heuristic advisor."
            return heuristic
        return AIReviewResult(
            ok=False,
            provider=config.provider,
            model=model,
            summary_verdict="CLI executable not found",
            overall_score=0,
            error=f"CLI executable not found for provider '{config.provider}'. Check PATH or provide --cli-path.",
        )

    cmd = [exe]

    try:
        if provider in {"codex", "codex_cli"}:
            cmd.extend(["exec", "--skip-git-repo-check", "--ephemeral", "-s", "read-only", "--color", "never"])
            if config.model:
                cmd.extend(["-m", config.model])
            if config.cli_args:
                cmd.extend(shlex.split(config.cli_args, posix=False))
            cmd.append("-")

        elif provider in {"antigravity", "ags", "antigravity_cli", "ags_cli"}:
            if config.cli_args:
                cmd.extend(shlex.split(config.cli_args, posix=False))
            else:
                cmd.extend(["chat", "--mode", "ask", "-"])

        elif provider in {"gemini_cli"}:
            cmd.extend(["-o", "json"])
            if config.model:
                cmd.extend(["-m", config.model])
            if config.cli_args:
                cmd.extend(shlex.split(config.cli_args, posix=False))

        elif provider in {"claude_cli"}:
            cmd.extend(["-p", "-"])
            if config.model:
                cmd.extend(["-m", config.model])
            if config.cli_args:
                cmd.extend(shlex.split(config.cli_args, posix=False))

        else:
            if config.cli_args:
                args_list = shlex.split(config.cli_args, posix=False)
                cmd.extend([a.replace("{prompt}", combined_prompt) for a in args_list])

        # Standard input is used across all providers to avoid Windows 32KB command line overflow (WinError 206)
        input_data = combined_prompt

        returncode, stdout, stderr = run_ai_cli_command(
            cmd,
            input_text=input_data,
            timeout=config.timeout_seconds,
        )

        raw_text = strip_ansi_escapes(stdout).strip()
        raw_err = strip_ansi_escapes(stderr).strip()

        if returncode == -1:
            if config.fallback_to_heuristic:
                heuristic = generate_heuristic_review(report)
                heuristic.sanitization_summary["note"] = f"CLI tool '{config.provider}' timed out after {config.timeout_seconds}s. Showing offline heuristic advisor."
                return heuristic
            return AIReviewResult(
                ok=False,
                provider=config.provider,
                model=model,
                summary_verdict="AI CLI execution timed out",
                overall_score=0,
                error=f"CLI execution timed out after {config.timeout_seconds}s",
            )

        if returncode != 0:
            json_obj = _extract_json_object(raw_text)
            if json_obj and ("summary_verdict" in json_obj or "overall_score" in json_obj):
                return _parse_ai_json_response(
                    json_obj,
                    provider=config.provider,
                    model=model,
                    raw_text=raw_text,
                    sanitization_summary=sanitization_summary,
                )
            err_msg = _clean_cli_error_message(raw_err, raw_text, returncode)
            if config.fallback_to_heuristic:
                heuristic = generate_heuristic_review(report)
                heuristic.sanitization_summary["note"] = f"CLI tool '{config.provider}' failed ({err_msg}). Fallen back to built-in offline heuristic advisor."
                heuristic.raw_response = raw_err or raw_text
                return heuristic
            return AIReviewResult(
                ok=False,
                provider=config.provider,
                model=model,
                summary_verdict="AI CLI execution failed",
                overall_score=0,
                error=err_msg,
                raw_response=raw_err or raw_text,
            )

        if not raw_text:
            if config.fallback_to_heuristic:
                heuristic = generate_heuristic_review(report)
                heuristic.sanitization_summary["note"] = f"CLI tool '{config.provider}' exited cleanly but emitted no output. Fallen back to built-in offline heuristic advisor."
                return heuristic
            return AIReviewResult(
                ok=False,
                provider=config.provider,
                model=model,
                summary_verdict="AI CLI returned empty response",
                overall_score=0,
                error="CLI process exited with code 0 but emitted no stdout output.",
            )

        if re.match(r"^Reading from stdin via:\s*\S+", raw_text, re.I):
            if config.fallback_to_heuristic:
                heuristic = generate_heuristic_review(report)
                heuristic.sanitization_summary["note"] = f"CLI tool '{config.provider}' opened an interactive editor session instead of returning headless review text. Fallen back to built-in offline heuristic advisor."
                return heuristic
            return AIReviewResult(
                ok=False,
                provider=config.provider,
                model=model,
                summary_verdict="AI CLI did not return headless output",
                overall_score=0,
                error="CLI opened an interactive session instead of returning text output to stdout.",
                raw_response=raw_text,
            )

        json_obj = _extract_json_object(raw_text)
        if json_obj:
            return _parse_ai_json_response(
                json_obj,
                provider=config.provider,
                model=model,
                raw_text=raw_text,
                sanitization_summary=sanitization_summary,
            )

        parsed_md = _parse_markdown_ai_response(
            raw_text,
            provider=config.provider,
            model=model,
            sanitization_summary=sanitization_summary,
            report=report,
        )
        if not parsed_md.ok and config.fallback_to_heuristic:
            heuristic = generate_heuristic_review(report)
            heuristic.sanitization_summary["note"] = f"CLI tool '{config.provider}' returned unparseable text ({parsed_md.error or 'unrecognized format'}). Fallen back to built-in offline heuristic advisor."
            heuristic.raw_response = raw_text
            return heuristic
        return parsed_md

    except Exception as exc:
        if config.fallback_to_heuristic:
            heuristic = generate_heuristic_review(report)
            heuristic.sanitization_summary["note"] = f"CLI execution error ({type(exc).__name__}: {exc}). Showing offline heuristic advisor."
            return heuristic
        return AIReviewResult(
            ok=False,
            provider=config.provider,
            model=model,
            summary_verdict="Unexpected error during AI CLI execution",
            overall_score=0,
            error=f"{type(exc).__name__}: {exc}",
        )


def query_ai_advisor(report: dict[str, Any], config: AIProviderConfig | None = None, redact: bool = True) -> AIReviewResult:
    """Query the configured AI provider with a sanitized audit report and parse structured recommendations."""
    cfg = config or AIProviderConfig()
    provider = cfg.provider.lower().replace("-", "_")

    if provider in {"heuristic", "mock", "offline"}:
        return generate_heuristic_review(report)

    if provider in CLI_PROVIDERS or cfg.is_cli_provider():
        return query_cli_advisor(report, config=cfg, redact=redact)

    system_prompt, user_prompt, sanitization_summary = build_advisor_prompt(report, redact=redact)
    api_key = cfg.resolve_api_key()
    model = cfg.resolve_model()
    endpoint = cfg.resolve_endpoint()

    if not api_key and provider in {"openai", "anthropic", "gemini"}:
        # Graceful fallback: return heuristic review with a helpful explanation
        heuristic = generate_heuristic_review(report)
        heuristic.sanitization_summary["note"] = f"No API key provided for {provider}; falling back to built-in heuristic advisor."
        return heuristic

    try:
        if provider == "openai":
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
            }
            body = {
                "model": model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "response_format": {"type": "json_object"},
            }
            req = urllib.request.Request(endpoint, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=cfg.timeout_seconds) as resp:
                resp_data = json.loads(resp.read().decode("utf-8"))
            choice = (resp_data.get("choices") or [{}])[0]
            raw_text = choice.get("message", {}).get("content", "")
            usage = resp_data.get("usage") or {}
            parsed_json = json.loads(_clean_json_text(raw_text))
            return _parse_ai_json_response(
                parsed_json,
                provider=provider,
                model=model,
                raw_text=raw_text,
                sanitization_summary=sanitization_summary,
                prompt_tokens=usage.get("prompt_tokens"),
                completion_tokens=usage.get("completion_tokens"),
            )

        elif provider == "anthropic":
            headers = {
                "Content-Type": "application/json",
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
            }
            body = {
                "model": model,
                "max_tokens": 16000,  # thinking counts towards this
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}],
            }
            req = urllib.request.Request(endpoint, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=cfg.timeout_seconds) as resp:
                resp_data = json.loads(resp.read().decode("utf-8"))
            if resp_data.get("stop_reason") in {"refusal", "max_tokens"}:
                reason = "declined to review this report" if resp_data["stop_reason"] == "refusal" else "ran out of room before finishing its answer"
                return AIReviewResult(
                    ok=False, provider=provider, model=model, summary_verdict="AI provider gave no usable answer", overall_score=0,
                    error=f"{model} {reason}. The built-in review still works.",
                )
            content_blocks = resp_data.get("content") or []
            raw_text = "".join(b.get("text", "") for b in content_blocks if b.get("type") == "text")
            usage = resp_data.get("usage") or {}
            parsed_json = json.loads(_clean_json_text(raw_text))
            return _parse_ai_json_response(
                parsed_json,
                provider=provider,
                model=model,
                raw_text=raw_text,
                sanitization_summary=sanitization_summary,
                prompt_tokens=usage.get("input_tokens"),
                completion_tokens=usage.get("output_tokens"),
            )

        elif provider == "gemini":
            headers = {"Content-Type": "application/json", "x-goog-api-key": api_key}  # a key in the URL ends up in logs
            body = {
                "contents": [
                    {
                        "parts": [
                            {"text": f"{system_prompt}\n\n{user_prompt}"}
                        ]
                    }
                ],
                "generationConfig": {
                    "responseMimeType": "application/json",
                },
            }
            req = urllib.request.Request(endpoint, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=cfg.timeout_seconds) as resp:
                resp_data = json.loads(resp.read().decode("utf-8"))
            candidates = resp_data.get("candidates") or []
            parts = ((candidates[0] if candidates else {}).get("content") or {}).get("parts") or []
            raw_text = "".join(part.get("text", "") for part in parts if not part.get("thought"))
            meta = resp_data.get("usageMetadata") or {}
            parsed_json = json.loads(_clean_json_text(raw_text))
            return _parse_ai_json_response(
                parsed_json,
                provider=provider,
                model=model,
                raw_text=raw_text,
                sanitization_summary=sanitization_summary,
                prompt_tokens=meta.get("promptTokenCount"),
                completion_tokens=meta.get("candidatesTokenCount"),
            )

        elif provider == "ollama":
            headers = {"Content-Type": "application/json"}
            body = {
                "model": model,
                "prompt": f"{system_prompt}\n\n{user_prompt}",
                "stream": False,
                "format": "json",
            }
            req = urllib.request.Request(endpoint, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=cfg.timeout_seconds) as resp:
                resp_data = json.loads(resp.read().decode("utf-8"))
            raw_text = resp_data.get("response", "")
            parsed_json = json.loads(_clean_json_text(raw_text))
            return _parse_ai_json_response(
                parsed_json,
                provider=provider,
                model=model,
                raw_text=raw_text,
                sanitization_summary=sanitization_summary,
                prompt_tokens=resp_data.get("prompt_eval_count"),
                completion_tokens=resp_data.get("eval_count"),
            )

        else:
            return AIReviewResult(
                ok=False,
                provider=provider,
                model=model,
                summary_verdict="Unsupported AI provider",
                overall_score=0,
                error=f"Unsupported AI provider: {provider}",
            )

    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        return AIReviewResult(
            ok=False,
            provider=provider,
            model=model,
            summary_verdict="AI provider HTTP request failed",
            overall_score=0,
            error=f"HTTP {exc.code} {exc.reason}: {err_body}",
        )
    except urllib.error.URLError as exc:
        return AIReviewResult(
            ok=False,
            provider=provider,
            model=model,
            summary_verdict="AI provider network connection failed",
            overall_score=0,
            error=f"Network error: {exc.reason}",
        )
    except json.JSONDecodeError as exc:
        return AIReviewResult(
            ok=False,
            provider=provider,
            model=model,
            summary_verdict="Failed to parse structured JSON from AI response",
            overall_score=0,
            error=f"JSON decode error: {exc}",
        )
    except Exception as exc:
        return AIReviewResult(
            ok=False,
            provider=provider,
            model=model,
            summary_verdict="Unexpected error during AI review",
            overall_score=0,
            error=f"{type(exc).__name__}: {exc}",
        )


def render_ai_review_markdown(result: AIReviewResult) -> str:
    """Format AI recommendations into structured Markdown."""
    lines = [
        "# ReconSpace AI Audit Advisor - Executive Review",
        "",
        f"**System Wellness Score:** `{result.overall_score}/100`  ",
        f"**AI Engine:** `{result.provider}` (`{result.model}`)  ",
        f"**Total Reclaimable Potential:** `{format_bytes(result.total_potential_reclaim_bytes)}`  ",
        f"**Privacy Sanitization:** `{'Applied (PII Redacted)' if result.sanitization_summary.get('redacted') else 'None'}`  ",
        "",
        "## Executive Summary",
        "",
        f"> {result.summary_verdict}",
        "",
    ]

    if result.critical_actions:
        lines.extend([
            "## [CRITICAL] Critical Actions (Immediate Attention)",
            "",
        ])
        for c in result.critical_actions:
            lines.extend([
                f"### [{c.id}] {c.title}",
                f"- **Safety Rating:** `{c.safety_rating}` | **Potential Reclaim:** `{format_bytes(c.impact_reclaim_bytes)}`",
                f"- **Summary:** {c.summary}",
                f"- **Technical Rationale:** {c.technical_detail}",
            ])
            if c.suggested_action:
                lines.extend([
                    "- **PowerShell Action Recipe:**",
                    "  ```powershell",
                    f"  {c.suggested_action}",
                    "  ```",
                ])
            if c.affected_paths:
                lines.append(f"- **Affected Targets:** `{', '.join(c.affected_paths)}`")
            lines.append("")

    if result.quick_wins:
        lines.extend([
            "## [QUICK WIN] Quick Wins (Safe High-Yield Optimizations)",
            "",
        ])
        for q in result.quick_wins:
            lines.extend([
                f"### [{q.id}] {q.title}",
                f"- **Safety Rating:** `{q.safety_rating}` | **Estimated Reclaim:** `{format_bytes(q.impact_reclaim_bytes)}`",
                f"- **Summary:** {q.summary}",
                f"- **Technical Rationale:** {q.technical_detail}",
            ])
            if q.suggested_action:
                lines.extend([
                    "- **PowerShell Action Recipe:**",
                    "  ```powershell",
                    f"  {q.suggested_action}",
                    "  ```",
                ])
            if q.affected_paths:
                lines.append(f"- **Affected Targets:** `{', '.join(q.affected_paths)}`")
            lines.append("")

    if result.safety_warnings:
        lines.extend([
            "## [SAFETY] Safety Warnings (What NOT to Touch)",
            "",
        ])
        for s in result.safety_warnings:
            lines.extend([
                f"### [{s.id}] {s.title}",
                f"- **Safety Rating:** `{s.safety_rating}`",
                f"- **Protection Scope:** {s.summary}",
                f"- **Technical Invariant:** {s.technical_detail}",
            ])
            if s.affected_paths:
                lines.append(f"- **Protected Paths:** `{', '.join(s.affected_paths)}`")
            lines.append("")

    if result.explainers:
        lines.extend([
            "## [EXPLAINER] Windows Architecture & Maintenance Explainers",
            "",
        ])
        for e in result.explainers:
            lines.extend([
                f"### [{e.id}] {e.title}",
                f"- **Concept:** {e.summary}",
                f"- **Architecture Deep Dive:** {e.technical_detail}",
            ])
            if e.suggested_action:
                lines.extend([
                    "- **Verification Command:**",
                    "  ```powershell",
                    f"  {e.suggested_action}",
                    "  ```",
                ])
            lines.append("")

    lines.extend([
        "---",
        "*Report generated by ReconSpace AI Audit Advisor. Zero-telemetry local audit architecture.*",
    ])
    return "\n".join(lines) + "\n"


def ai_review_to_json(result: AIReviewResult) -> dict[str, Any]:
    """Serialize AIReviewResult to JSON-compatible dictionary."""
    return result.to_dict()
