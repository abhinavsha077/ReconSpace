# Action Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Transform ReconSpace into an active, reversible Windows Care & Cleanup Action Engine powered by MangoDisk rule sets, NTFS hardlink duplicate protection, app leftover discovery, and 1-click system maintenance.

**Architecture:** A unified action controller handles reversible file recycling (`SHFileOperationW` + `FOF_ALLOWUNDO`), hardlink-safe twin pruning, and Win32 maintenance commands, streaming live status updates over SSE to the web dashboard.

**Tech Stack:** Python 3.11+, Win32 API (`ctypes.windll.shell32`, `kernel32`, `psapi`, `dnsapi`), SSE HTTP server in `webapp.py`.

## Global Constraints
- Target platform: Windows 10 & 11 (64-bit).
- Core safety: 100% reversible via Windows Recycle Bin (`FOF_ALLOWUNDO`); no permanent unrecoverable deletion by default.
- System integrity: System paths (`C:\Windows`, `Program Files`, user personal roots, symlinks) are strictly protected.
- Privacy & network: Zero outbound external network calls; loopback only (`127.0.0.1`).
- Zero drivers: No third-party kernel drivers or background NT services.

---

### Task 1: Declarative Cache Rules Expansion (MangoDisk Port)

**Files:**
- Modify: `Source/reconspace/rules.py`
- Modify: `Source/reconspace/classify.py`
- Test: `Source/tests/test_rules_expansion.py`

**Interfaces:**
- Consumes: `os.environ` Known Folders (`LOCALAPPDATA`, `APPDATA`, `USERPROFILE`)
- Produces: Expanded rule definitions for GPU/DirectX shaders, AI caches (Claude, HuggingFace, Ollama, Cursor), and dev build artifacts (Node `.turbo`, `.next/cache`, Python caches, Rust `target`).

- [ ] **Step 1: Write the failing test**
Create `Source/tests/test_rules_expansion.py` testing new cache rule discovery.

- [ ] **Step 2: Run test to verify it fails**
Run: `pytest Source/tests/test_rules_expansion.py`
Expected: FAIL (new rule keys and shader categories not found).

- [ ] **Step 3: Implement new cache rules in `rules.py` and `classify.py`**
Add DirectX shader cache paths (D3D, NVIDIA, AMD, Intel), AI cache paths, and developer build caches.

- [ ] **Step 4: Run test to verify it passes**
Run: `pytest Source/tests/test_rules_expansion.py`
Expected: PASS.

- [ ] **Step 5: Commit**
```bash
git add Source/reconspace/rules.py Source/reconspace/classify.py Source/tests/test_rules_expansion.py
git commit -m "feat(rules): expand cache rules with DirectX shaders, AI, and dev tooling from MangoDisk"
```

---

### Task 2: NTFS Hardlink-Aware Duplicate Deletion & Safety Selection

**Files:**
- Modify: `Source/reconspace/duplicates.py`
- Test: `Source/tests/test_duplicates_hardlink.py`

**Interfaces:**
- Consumes: Win32 `GetFileInformationByHandle` (`dwVolumeSerialNumber`, `nFileIndexHigh`, `nFileIndexLow`)
- Produces: `get_file_identity(path) -> tuple[int, int]`, `select_duplicate_actions(cluster) -> dict`

- [ ] **Step 1: Write the failing test**
Create `Source/tests/test_duplicates_hardlink.py` checking that hardlink twins share File ID and clusters always preserve the primary copy.

- [ ] **Step 2: Run test to verify it fails**
Run: `pytest Source/tests/test_duplicates_hardlink.py`
Expected: FAIL.

- [ ] **Step 3: Implement hardlink awareness and smart preservation in `duplicates.py`**
Implement Win32 `GetFileInformationByHandle` query, detect hardlinks, and assign `PRESERVED_ORIGINAL` to the oldest file in the cluster while marking redundant clones for safe recycling.

- [ ] **Step 4: Run test to verify it passes**
Run: `pytest Source/tests/test_duplicates_hardlink.py`
Expected: PASS.

- [ ] **Step 5: Commit**
```bash
git add Source/reconspace/duplicates.py Source/tests/test_duplicates_hardlink.py
git commit -m "feat(duplicates): add NTFS hardlink tracking and smart original preservation"
```

---

### Task 3: App Leftover Recognition Engine

**Files:**
- Modify: `Source/reconspace/ownership.py`
- Test: `Source/tests/test_leftovers.py`

**Interfaces:**
- Consumes: `get_installed_apps()` from Windows registry
- Produces: `scan_orphaned_app_data() -> list[dict]`

- [ ] **Step 1: Write the failing test**
Create `Source/tests/test_leftovers.py` testing orphaned directory identification in AppData/ProgramData.

- [ ] **Step 2: Run test to verify it fails**
Run: `pytest Source/tests/test_leftovers.py`
Expected: FAIL.

- [ ] **Step 3: Implement leftover detection in `ownership.py`**
Tokenize installed app names and publishers, scan `%LOCALAPPDATA%`, `%APPDATA%`, `%PROGRAMDATA%`, and flag unreferenced storage directories as leftover candidates.

- [ ] **Step 4: Run test to verify it passes**
Run: `pytest Source/tests/test_leftovers.py`
Expected: PASS.

- [ ] **Step 5: Commit**
```bash
git add Source/reconspace/ownership.py Source/tests/test_leftovers.py
git commit -m "feat(ownership): add tokenized application leftover detection"
```

---

### Task 4: Interactive Windows Maintenance Suite Expansion

**Files:**
- Modify: `Source/reconspace/maintenance.py`
- Test: `Source/tests/test_maintenance_suite.py`

**Interfaces:**
- Consumes: Win32 `dnsapi.dll`, `psapi.dll`, shell commands
- Produces: `restart_explorer_shell()`, `run_maintenance_task(task_id)`

- [ ] **Step 1: Write the failing test**
Create `Source/tests/test_maintenance_suite.py` checking maintenance catalog and dispatch.

- [ ] **Step 2: Run test to verify it fails**
Run: `pytest Source/tests/test_maintenance_suite.py`
Expected: FAIL.

- [ ] **Step 3: Implement maintenance tasks in `maintenance.py`**
Add 10-task catalog, Explorer restart with icon cache cleanup, DNS flush, and RAM purge dispatchers.

- [ ] **Step 4: Run test to verify it passes**
Run: `pytest Source/tests/test_maintenance_suite.py`
Expected: PASS.

- [ ] **Step 5: Commit**
```bash
git add Source/reconspace/maintenance.py Source/tests/test_maintenance_suite.py
git commit -m "feat(maintenance): add 10-task Windows maintenance catalog and execution"
```

---

### Task 5: Reversible Execution Engine with Preflight Locks & Process Guards

**Files:**
- Modify: `Source/reconspace/runner.py`
- Test: `Source/tests/test_runner_actions.py`

**Interfaces:**
- Consumes: Plan manifest, approved IDs
- Produces: `execute_action_pipeline(request, progress_callback=None) -> dict`

- [ ] **Step 1: Write the failing test**
Create `Source/tests/test_runner_actions.py` testing preflight lock checks and reversible Recycle Bin execution.

- [ ] **Step 2: Run test to verify it fails**
Run: `pytest Source/tests/test_runner_actions.py`
Expected: FAIL.

- [ ] **Step 3: Implement preflight process checks and execution pipeline in `runner.py`**
Check running processes for locked applications (e.g. `chrome.exe`, `discord.exe`), safely skip locked files, and recycle approved items via `SHFileOperationW` + `FOF_ALLOWUNDO`.

- [ ] **Step 4: Run test to verify it passes**
Run: `pytest Source/tests/test_runner_actions.py`
Expected: PASS.

- [ ] **Step 5: Commit**
```bash
git add Source/reconspace/runner.py Source/tests/test_runner_actions.py
git commit -m "feat(runner): implement preflight lock checks and unified action pipeline"
```

---

### Task 6: Web Dashboard Action Endpoints & Real-Time UI Integration

**Files:**
- Modify: `Source/reconspace/webapp.py`
- Test: `Source/tests/test_webapp_actions.py`

**Interfaces:**
- Consumes: `execute_action_pipeline`, `run_maintenance_task`
- Produces: `POST /api/action/execute`, `GET /api/action/stream`, `POST /api/action/maintenance`, `POST /api/action/recycle-bin`, UI "Clean Now" button & live progress modal.

- [ ] **Step 1: Write the failing test**
Create `Source/tests/test_webapp_actions.py` verifying web endpoints return correct JSON and stream progress events.

- [ ] **Step 2: Run test to verify it fails**
Run: `pytest Source/tests/test_webapp_actions.py`
Expected: FAIL.

- [ ] **Step 3: Implement endpoints and UI components in `webapp.py`**
Add API endpoints, live progress modal, "Clean Now" trigger, and Recycle Bin receipt.

- [ ] **Step 4: Run test to verify it passes**
Run: `pytest Source/tests/test_webapp_actions.py`
Expected: PASS.

- [ ] **Step 5: Commit**
```bash
git add Source/reconspace/webapp.py Source/tests/test_webapp_actions.py
git commit -m "feat(webapp): add in-app action execution, SSE progress stream, and live clean modal"
```

---

### Task 7: Full System Verification & Regression Testing

**Files:**
- Test: All tests in `Source/tests`
- Rebuild: `Source/run_reconspace.bat` validation check

- [ ] **Step 1: Run complete test suite**
Run: `pytest Source/tests -v`
Expected: All tests PASS.

- [ ] **Step 2: Final Commit and package verification**
Verify clean git status and commit final integration artifacts.
