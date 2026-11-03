# ReconSpace Actionable Optimizer & Safe Remediation Suite Design

**Author:** Antigravity  
**Date:** 2026-11-04  
**Status:** Approved  
**Target:** ReconSpace v1.5.0 / Archive Win - PC Cleaner

---

## 1. Executive Summary

ReconSpace transitions from a reconnaissance-only suite into a **dual-mode Reconnaissance & Safe Action Execution Engine**. The action suite delivers hardware-aware Windows system optimization, safe service management, multi-user bloat/telemetry remediation, advanced component-store disk cleanup, and an enterprise Intune Proactive Remediation pack exporter.

Every action is cryptographically signed, pre-flight safety-gated (System Restore Point, battery guard, admin verification), recorded in an inverse rollback ledger, and 100% reversible.

---

## 2. Core Architecture & Subsystems

```
Source/reconspace/actions/
├── __init__.py           # Action catalog, plan builder, dispatch router
├── base.py               # BaseAction, ActionType, ActionStatus, ActionResult
├── ledger.py             # Cryptographic rollback ledger (JSON state reversal)
├── safety.py             # Pre-flight gates: System Restore Point, battery, admin check
├── system_tuning.py      # Hardware-aware: SvcHostSplit, Pagefile, Hibernation, Latency, HAGS
├── service_manager.py    # Service startup states (Disabled, Manual, Auto, DelayedAuto)
├── debloat_registry.py   # Context menu, ads, Recall, multi-user & Default hive mounts
├── disk_cleanup.py       # DISM component-store, delivery optimization, browser shader caches
└── intune_exporter.py    # Generates Detection.ps1 & Remediation.ps1 for Intune fleet deployment
```

### 2.1 The Action Pipeline

1. **Scan & Profile:** System hardware is evaluated (RAM, disk type SSD/HDD, chassis Desktop/Laptop).
2. **Plan Generation:** Action items are generated with `action_type`, `target`, `current_state`, `desired_state`, and `estimated_benefit`.
3. **Approval Gate:** Items require explicit user selection in CLI or Care UI. Unapproved items are skipped.
4. **Pre-flight Safety:**
   - Administrative privilege verified (`IsUserAnAdmin`).
   - AC power status verified (warns if laptop on battery < 20%).
   - System Restore Point created via `Checkpoint-Computer`. If failed, fallback registry export created.
5. **Atomic Execution:**
   - Handlers read and store exact pre-execution state.
   - Target configuration is applied and verified.
   - Inverse rollback action is serialized to signed `rollback_ledger_<timestamp>.json`.
6. **Verification & Audit:** Post-action state is read back. Mismatches are flagged as failures and logged.

---

## 3. Subsystem Detailed Specifications

### 3.1 Hardware-Aware System Tuning (`system_tuning.py`)

* **SvcHostSplitThresholdInKB:** Reads physical RAM via CIM/`kernel32`. If RAM $\ge$ 4GB, sets `HKLM\SYSTEM\CurrentControlSet\Control\SvcHostSplitThresholdInKB` to physical RAM in KB, preventing shared service crashes.
* **Hibernation / Fast Startup:**
  * *Desktop:* `powercfg -h off` removes `hiberfil.sys` (recovering full RAM size in GB) and disables Fast Startup lockups.
  * *Laptop:* Leaves hibernation enabled for critical battery suspend, or switches to reduced hibernation (`powercfg /hibernate /type reduced`) saving 50% space while retaining Fast Startup.
* **Pagefile Optimization:**
  * Direct registry write to `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PagingFiles` (bypasses WMI Put "Value out of range" Win11 bug).
  * RAM $\ge$ 32GB: `?:\pagefile.sys` (system-managed).
  * RAM $<$ 32GB: fixed range `C:\pagefile.sys 4096 <max>` (max = 8192 for <8GB, 16384 for <16GB, 24576 for <32GB).
* **Multimedia & Latency:**
  * `NetworkThrottlingIndex` = `0xffffffff` (disables 10-packet throttling in NDIS).
  * `SystemResponsiveness` = `10` (reserves 90% CPU for foreground interactive workloads).
  * `LongPathsEnabled` = `1` (enables >260 character NTFS paths).
  * `WaitToKillServiceTimeout` = `"5000"` (reduces hung shutdown wait to 5 seconds).
* **GPU & Gaming:**
  * Hardware-Accelerated GPU Scheduling: `HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\HwSchMode` = `2`.

### 3.2 Safe Service Management (`service_manager.py`)

* **Target Services:**
  * *Disabled:* `AppVClient`, `NetTcpPortSharing`, `DialogBlockingService`, `UevAgentService`, `RetailDemo`.
  * *Demand (Manual):* Low-priority consumer and peripheral services (`Fax`, `MapsBroker`, `WebClient`, `WerSvc`, `wisvc`, `XblAuthManager`, `XboxNetApiSvc`, `bthserv`, etc.).
  * *Delayed-Auto:* `WSearch`, `wuauserv`, `SecurityHealthService`.
* **Invariants & Safety Rules:**
  * Never modify AppLocker (`AppIDSvc`), Windows Defender (`WinDefend`), Windows Firewall (`MpsSvc`), RPC (`RpcSs`), or EventLog (`EventLog`).
  * Check current status from `HKLM\SYSTEM\CurrentControlSet\Services\<Name>\Start`. If already matching, skip.
  * Gracefully catch `Access Denied` for protected services, categorizing them as `SKIPPED_PROTECTED`.

### 3.3 Multi-User & Default Hive Debloat (`debloat_registry.py`)

* **Target Settings:**
  * Classic Context Menu: `HKU\<SID>\SOFTWARE\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32` default value `""`.
  * Taskbar End Task: `HKU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\TaskbarDeveloperSettings\TaskbarEndTask` = `1`.
  * Explorer Default View: `HKU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\LaunchTo` = `1` (This PC).
  * Search & Bing Ads: `HKU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Search\BingSearchEnabled` = `0`.
  * Windows Recall: `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI\AllowRecallEnablement` = `0`.
  * Consumer Content Delivery: `ContentDeliveryAllowed` = `0`, `SubscribedContent-*` = `0`.
* **Multi-User Mounting Safety:**
  * Targets active loaded SIDs matching `^S-1-(5-21|12-1)(-\d+)+$`, excluding `_Classes` and service accounts.
  * Offline user profiles (`C:\Users\*\NTUSER.DAT`): mounts to `HKU\ReconTempHive`.
  * Default profile template (`C:\Users\Default\NTUSER.DAT`): mounts to `HKU\ReconDefaultHive`, ensuring all future user accounts inherit optimized configuration.
  * Mandatory GC cleanups (`[gc]::Collect()`) before `reg unload` to prevent intermittent "Access Denied" or locked profile hives.

### 3.4 Advanced Safe Disk Cleanup (`disk_cleanup.py`)

* **DISM Component Store:** Executes `Dism.exe /Online /Cleanup-Image /StartComponentCleanup` with a 30-minute timeout guard and stdout/stderr capture.
* **Delivery Optimization & Crash Logs:** Cleans `%SystemRoot%\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Logs` and `%LocalAppData%\CrashDumps`.
* **Browser Code & Shader Caches:** Cleans Chrome, Edge, and Firefox shader and code caches (`Code Cache\js`, `Code Cache\wasm`, `GPUCache`, `GrShaderCache`, `startupCache`).
* **Preservation Guarantees:**
  * Strictly preserves `OfficeFileCache` (resolving the TBOK sync-data-loss bug).
  * Strictly preserves browser logins, history, cookies, and bookmarks.
  * Deletions go to Windows Recycle Bin via `safe_recycle_path()` (`SHFileOperationW` with `FOF_ALLOWUNDO`).

### 3.5 Rollback Engine (`ledger.py`)

* **Ledger Format:** Each optimization session generates a signed JSON ledger at `Source/output/ledgers/rollback_<id>.json`.
* **Inverse State Mapping:**
  * `REGISTRY_SET`: records prior value name, type, and data (or `_KEY_DID_NOT_EXIST`). Rollback deletes key or restores prior value.
  * `SERVICE_CONFIG`: records prior `Start` and `DelayedAutostart` values. Rollback reapplies previous startup type.
  * `POWER_HIBERNATION`: records prior hibernation state. Rollback toggles `powercfg -h on|off`.
* **1-Click Rollback:** `reconspace.actions.rollback(ledger_id)` restores exact previous values in reverse chronological order.

### 3.6 Intune Exporter (`intune_exporter.py`)

* Generates a deployment-ready `.zip` containing:
  * `Detection.ps1`: verifies version marker, failure count, and pagefile configuration.
  * `Remediation.ps1`: headless, idempotent PowerShell remediation script with error handling and restore point gating.
  * `DEPLOYMENT_GUIDE.md`: instructions for Intune Proactive Remediations configuration.

---

## 4. Testing & Verification Plan

1. **Unit Tests:**
   * Test registry action serialization and inverse rollback state generation.
   * Test service startup type mapping and protected service rejection.
   * Test hardware-aware policy formulas (RAM sizing thresholds, Desktop vs Laptop).
   * Test Intune script generation string formatting and syntax validity.
   * Test ledger integrity hashing and verification.
2. **Integration Tests:**
   * Test end-to-end dry-run execution: verify plan generates valid signed manifest.
   * Test simulated rollback: verify rollback restores inverse values.
   * Verify all 276 existing tests continue to pass with 0 regressions.
