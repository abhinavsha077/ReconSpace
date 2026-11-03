# ReconSpace Actionable Optimizer & Safe Remediation Suite Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Transform ReconSpace into an actionable Windows optimizer and remediation engine with hardware-aware tuning, safe service configuration, multi-user registry deployment, advanced disk cleanup, 1-click reversible rollback ledger, and Intune fleet exporter.

**Architecture:** Python-native action handlers organized under `Source/reconspace/actions/` executing cryptographically signed plans with pre-flight safety gates (System Restore Point, battery guard, admin checks), serializing inverse rollback states to a persistent ledger, and exposing web/CLI interfaces.

**Tech Stack:** Python 3.11+, Win32 Registry (`winreg`), Win32 Shell API (`ctypes`), CIM/WMI (`win32_physicalmemory`, `win32_systemenclosure`), PowerShell 5.1/7.

## Global Constraints
- Strict reversibility: every state modification MUST capture its prior state and persist an inverse rollback instruction in the signed ledger.
- System directory protection: file removals must delegate to `safe_recycle_path()` (`SHFileOperationW` with `FOF_ALLOWUNDO`) and must reject `is_system_protected_path()`. Never raw unconfirmed deletions.
- Protected services invariant: never alter `AppIDSvc`, `WinDefend`, `MpsSvc`, `RpcSs`, or `EventLog`. Catch `Access Denied` on protected services and categorize as `SKIPPED_PROTECTED`.
- Zero data loss: `OfficeFileCache` must NEVER be cleaned; browser session data (cookies, history, logins) must never be cleaned.
- Mirroring: any code added or modified in `Source/reconspace` must also be kept mirrored in `App/reconspace`.

---

### Task 1: Action Base Protocol & Reversible Rollback Ledger

**Files:**
- Create: `Source/reconspace/actions/__init__.py`
- Create: `Source/reconspace/actions/base.py`
- Create: `Source/reconspace/actions/ledger.py`
- Test: `Source/tests/test_action_ledger.py`

**Interfaces:**
- Consumes: Python standard library (`json`, `hashlib`, `time`, `pathlib`, `enum`).
- Produces: `ActionType`, `ActionStatus`, `ActionResult`, `BaseAction`, `ReversibleLedger`, `create_ledger()`, `load_ledger()`.

- [ ] **Step 1: Write test for BaseAction and ReversibleLedger**
Create `Source/tests/test_action_ledger.py` testing ledger creation, item recording, inverse state computation, signature hashing, and serialization.

- [ ] **Step 2: Run test to verify it fails**
Run: `pytest Source/tests/test_action_ledger.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'reconspace.actions'`

- [ ] **Step 3: Implement `base.py` and `ledger.py`**
Implement action interfaces, status enums, and the reversible ledger with deterministic SHA-256 signing.

- [ ] **Step 4: Run test to verify it passes**
Run: `pytest Source/tests/test_action_ledger.py -v`
Expected: PASS

- [ ] **Step 5: Mirror to `App/reconspace/actions/`**
Copy implemented files to `App/reconspace/actions/`.

---

### Task 2: Pre-Flight Safety Gates & Hardware Profiling

**Files:**
- Create: `Source/reconspace/actions/safety.py`
- Create: `Source/reconspace/actions/system_tuning.py`
- Test: `Source/tests/test_action_system_tuning.py`

**Interfaces:**
- Consumes: `base.py`, `ledger.py`, `ctypes`, `subprocess`, `winreg`.
- Produces: `create_system_restore_point()`, `check_preflight_safety()`, `get_hardware_profile()`, `compute_svchost_split_kb()`, `compute_pagefile_target()`, `apply_system_tuning()`.

- [ ] **Step 1: Write test for system tuning formulas and safety checks**
Create `Source/tests/test_action_system_tuning.py` testing RAM to SvcHostSplit calculations, pagefile formulas (<32GB vs >=32GB), chassis hibernation logic (desktop vs laptop), and safety gate mocks.

- [ ] **Step 2: Run test to verify it fails**
Run: `pytest Source/tests/test_action_system_tuning.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `safety.py` and `system_tuning.py`**
Implement restore point trigger, registry backup fallback, hardware profiling, and tuning action execution with rollback recording.

- [ ] **Step 4: Run test to verify it passes**
Run: `pytest Source/tests/test_action_system_tuning.py -v`
Expected: PASS

- [ ] **Step 5: Mirror to `App/reconspace/actions/`**
Copy implemented files to `App/reconspace/actions/`.

---

### Task 3: Windows Service Manager & Startup Automation

**Files:**
- Create: `Source/reconspace/actions/service_manager.py`
- Test: `Source/tests/test_action_service_manager.py`

**Interfaces:**
- Consumes: `base.py`, `ledger.py`, `winreg`, `subprocess`.
- Produces: `ServiceStartupType`, `get_service_startup()`, `configure_service_startup()`, `apply_service_plan()`, `PROTECTED_SERVICES`.

- [ ] **Step 1: Write test for service manager**
Create `Source/tests/test_action_service_manager.py` testing startup state detection, protected service invariant guards (`WinDefend`, `AppIDSvc`), and rollback generation.

- [ ] **Step 2: Run test to verify it fails**
Run: `pytest Source/tests/test_action_service_manager.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `service_manager.py`**
Implement registry state inspection, `sc.exe config` execution with access-denied handling, and rollback state capture.

- [ ] **Step 4: Run test to verify it passes**
Run: `pytest Source/tests/test_action_service_manager.py -v`
Expected: PASS

- [ ] **Step 5: Mirror to `App/reconspace/actions/`**
Copy to `App/reconspace/actions/service_manager.py`.

---

### Task 4: Debloat Registry & Multi-User Hive Engine

**Files:**
- Create: `Source/reconspace/actions/debloat_registry.py`
- Test: `Source/tests/test_action_debloat_registry.py`

**Interfaces:**
- Consumes: `base.py`, `ledger.py`, `winreg`, `subprocess`.
- Produces: `get_user_sid_list()`, `apply_classic_context_menu()`, `apply_taskbar_end_task()`, `apply_debloat_to_loaded_users()`, `apply_debloat_to_offline_profiles()`, `apply_debloat_to_default_profile()`.

- [ ] **Step 1: Write test for debloat registry actions**
Create `Source/tests/test_action_debloat_registry.py` testing SID pattern filtering (`^S-1-(5-21|12-1)(-\d+)+$`), setting applications, and rollback state.

- [ ] **Step 2: Run test to verify it fails**
Run: `pytest Source/tests/test_action_debloat_registry.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `debloat_registry.py`**
Implement classic context menu, Recall disablement, ad suppressions, and multi-user profile iteration with GC-guarded hive unloads.

- [ ] **Step 4: Run test to verify it passes**
Run: `pytest Source/tests/test_action_debloat_registry.py -v`
Expected: PASS

- [ ] **Step 5: Mirror to `App/`**
Copy to `App/reconspace/actions/debloat_registry.py`.

---

### Task 5: Advanced Safe Disk Cleaner & DISM Component Store

**Files:**
- Create: `Source/reconspace/actions/disk_cleanup.py`
- Test: `Source/tests/test_action_disk_cleanup.py`

**Interfaces:**
- Consumes: `base.py`, `runner.py` (`safe_recycle_path`, `is_system_protected_path`), `subprocess`.
- Produces: `run_dism_component_cleanup()`, `cleanup_delivery_optimization_logs()`, `cleanup_browser_shader_caches()`, `execute_safe_disk_cleanup()`.

- [ ] **Step 1: Write test for disk cleanup actions**
Create `Source/tests/test_action_disk_cleanup.py` testing DISM arguments, timeout wrapper, cache location targeting, and strict protection of `OfficeFileCache`.

- [ ] **Step 2: Run test to verify it fails**
Run: `pytest Source/tests/test_action_disk_cleanup.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `disk_cleanup.py`**
Implement DISM runner with 30-min timeout, browser shader/code cache cleaner, delivery optimization log cleaner, and Recycle Bin delegation.

- [ ] **Step 4: Run test to verify it passes**
Run: `pytest Source/tests/test_action_disk_cleanup.py -v`
Expected: PASS

- [ ] **Step 5: Mirror to `App/`**
Copy to `App/reconspace/actions/disk_cleanup.py`.

---

### Task 6: Intune Fleet Remediation Pack Exporter

**Files:**
- Create: `Source/reconspace/actions/intune_exporter.py`
- Test: `Source/tests/test_action_intune_exporter.py`

**Interfaces:**
- Consumes: `base.py`, `system_tuning.py`, `service_manager.py`, `debloat_registry.py`, `zipfile`.
- Produces: `generate_detection_script()`, `generate_remediation_script()`, `export_intune_package()`.

- [ ] **Step 1: Write test for Intune exporter**
Create `Source/tests/test_action_intune_exporter.py` testing generated PowerShell script syntax, configuration injection, and ZIP bundle creation.

- [ ] **Step 2: Run test to verify it fails**
Run: `pytest Source/tests/test_action_intune_exporter.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `intune_exporter.py`**
Implement script template generation and packaging into zip format.

- [ ] **Step 4: Run test to verify it passes**
Run: `pytest Source/tests/test_action_intune_exporter.py -v`
Expected: PASS

- [ ] **Step 5: Mirror to `App/`**
Copy to `App/reconspace/actions/intune_exporter.py`.

---

### Task 7: CLI, WebApp API & Care UI Integration

**Files:**
- Modify: `Source/reconspace/cli.py`
- Modify: `Source/reconspace/webapp.py`
- Modify: `App/reconspace/cli.py`
- Modify: `App/reconspace/webapp.py`
- Test: `Source/tests/test_action_webapp_cli.py`

**Interfaces:**
- Consumes: `actions` package modules.
- Produces: CLI commands `reconspace optimize`, `reconspace rollback`, `reconspace export-intune`; WebApp REST endpoints `/api/actions/plan`, `/api/actions/execute`, `/api/actions/rollback`, `/api/actions/export-intune`.

- [ ] **Step 1: Write test for webapp action endpoints and CLI handler**
Create `Source/tests/test_action_webapp_cli.py` testing endpoints with session token authentication, plan generation, execution, rollback, and Intune export.

- [ ] **Step 2: Run test to verify it fails**
Run: `pytest Source/tests/test_action_webapp_cli.py -v`
Expected: FAIL

- [ ] **Step 3: Implement endpoints in `webapp.py` and command in `cli.py`**
Wire the actions engine into webapp routes and CLI subcommands.

- [ ] **Step 4: Run test to verify it passes**
Run: `pytest Source/tests/test_action_webapp_cli.py -v`
Expected: PASS

- [ ] **Step 5: Run complete test suite (all tests)**
Run: `pytest Source/tests -v`
Expected: 100% PASS with 0 regressions.
