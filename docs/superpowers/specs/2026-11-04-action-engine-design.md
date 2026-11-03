# ReconSpace Action Engine: Architecture & Specification

## 1. Overview & Objective
Transform ReconSpace from a read-only reconnaissance suite into an active, reversible **Windows Care & Cleanup Action Engine**.
All filesystem modifications use the **Windows Shell Recycle Bin (`FOF_ALLOWUNDO`)** by default. Zero kernel drivers, zero external network telemetry, and strict system path protection invariants are preserved.

---

## 2. Core Pillars & Capabilities

```mermaid
graph TD
    UI[ReconSpace Web Dashboard] -->|POST /api/action/execute| Router[Action Engine Controller]
    
    subgraph Execution Subsystems
        Router --> Preflight[Safety Preflight Guard]
        Preflight --> CleanExec[Reversible Recycle Bin Engine]
        Preflight --> DupExec[Hardlink-Aware Duplicate Pruner]
        Preflight --> MaintExec[1-Click Windows Maintenance]
        Preflight --> LeftoverExec[App Leftovers Purger]
    end
    
    CleanExec --> WinShell[Win32 SHFileOperationW FOF_ALLOWUNDO]
    DupExec --> WinShell
    LeftoverExec --> WinShell
    MaintExec --> Win32API[Win32 API: EmptyWorkingSet / DnsFlushResolverCache]
    
    CleanExec --> SSE[Real-Time Progress Event Stream]
    SSE --> UI
```

### Pillar 1: Declarative Cache Rules (MangoDisk Port)
Port MangoDisk's verified cache categories into `Source/reconspace/rules.py` & `classify.py`:
- **DirectX & GPU Shaders**:
  - `%LOCALAPPDATA%\D3DSCache`
  - `%LOCALAPPDATA%\NVIDIA\DXCache`, `GLCache`, `NV_Cache`
  - `%LOCALAPPDATA%\AMD\DxCache`, `DxcCache`, `GLCache`, `VkCache`
  - `%LOCALAPPDATA%\Intel\ShaderCache`, `D3DSCache`
- **AI Tooling Caches**:
  - Claude Code cache (`%USERPROFILE%\.claude\cache`)
  - HuggingFace model/XET cache (`%USERPROFILE%\.cache\huggingface\xet`)
  - Ollama manifest cache (`%USERPROFILE%\.ollama\models\manifests`)
  - Cursor editor update/workspace caches (`%LOCALAPPDATA%\cursor-updater`, `%APPDATA%\Cursor\User\workspaceStorage\*\state.vscdb`)
- **Developer Build Artifacts**:
  - Node: `.turbo`, `.next/cache`, `.nuxt`, `.angular/cache`
  - Python: `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `__pycache__`, `.tox`
  - Rust: `target/debug/build`, `target/release/build`, Cargo git/registry caches
  - .NET: `bin/`, `obj/`
  - Gradle / Maven: `.gradle/caches`, `.m2/repository`
  - CMake: `build/CMakeCache.txt`

### Pillar 2: Reversible Action Runner (`Source/reconspace/runner.py`)
- **Win32 Shell File Operations**:
  - `SHFileOperationW` with `FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI`.
  - Double-null terminated UTF-16 path strings.
- **Preflight Lock & Process Guard**:
  - Checks if applications associated with the cache are actively running (e.g. `chrome.exe` for Chrome cache, `code.exe` for VSCode cache).
  - Skips or warns on locked files without crashing.
- **Strict Protected Path Invariants**:
  - Blocks drive roots (`C:\`), Windows system roots (`C:\Windows`, `System32`, `WinSxS`), `Program Files`, `ProgramData\Microsoft`, `System Volume Information`, `$Recycle.Bin`, user profile roots, and personal folders (`Desktop`, `Documents`, `Pictures`, `Downloads`).
  - Rejects junctions and directory symlinks to avoid unlinking targets.

### Pillar 3: Hardlink-Aware Duplicate Deletion (`Source/reconspace/duplicates.py`)
- **Hardlink Identification**:
  - Query Win32 `BY_HANDLE_FILE_INFORMATION` via `GetFileInformationByHandle` for `dwVolumeSerialNumber`, `nFileIndexHigh`, and `nFileIndexLow`.
  - Paths sharing identical volume and FileId are hardlink twins: deleting one does not reclaim space; deleting both loses data.
- **Smart Primary Selection**:
  - In any duplicate cluster, sort candidates by modification time (oldest first) and path priority.
  - Primary candidate is marked **`PRESERVED_ORIGINAL`** and cannot be deleted.
  - Redundant clones can be safely moved to Recycle Bin.

### Pillar 4: App Leftover Recognition (`Source/reconspace/ownership.py`)
- Discover orphaned directories in `%LOCALAPPDATA%`, `%APPDATA%`, and `%PROGRAMDATA%`.
- Build tokenized set of installed applications from registry (`HKLM` / `HKCU` `Software\Microsoft\Windows\CurrentVersion\Uninstall`) and AppX package manifest.
- Flag directories without matching installed applications or active background services as uninstalled leftovers.

### Pillar 5: Windows 1-Click Maintenance (`Source/reconspace/maintenance.py`)
- **RAM Optimization**: Working set trim across non-system processes via `EmptyWorkingSet`.
- **DNS Cache**: Direct invocation of `DnsFlushResolverCache` from `dnsapi.dll`.
- **Explorer Shell Refresh**: Purge `%LOCALAPPDATA%\IconCache.db` and trigger Explorer shell reload.
- **SSD TRIM**: Trigger Windows `Optimize-Volume -DriveLetter C -ReTrim` via PowerShell recipe or elevated task.

### Pillar 6: Real-Time Web Experience (`Source/reconspace/webapp.py`)
- **API Endpoints**:
  - `POST /api/action/execute`: Executes approved item IDs with dry-run/live options.
  - `GET /api/action/stream`: SSE progress stream yielding `{current, total, bytes_freed, current_item, status}`.
  - `POST /api/action/maintenance`: Executes chosen maintenance task.
  - `POST /api/action/recycle-bin`: Launches Windows Recycle Bin folder.
- **Frontend UI**:
  - "Clean Now" button on Guided Care summary view and review drawers.
  - Live modal dialog with radial progress spinner, real-time byte reclaim counter, and scrolling activity feed.
  - Summary receipt with confirmation stamp and "Open Recycle Bin" button.

---

## 3. Data Structures & Protocols

### Action Execution Request
```json
{
  "action": "execute",
  "approved_ids": ["cache_directx_shaders", "dup_candidate_42"],
  "dry_run": false,
  "confirm": true
}
```

### SSE Progress Event Format
```text
event: progress
data: {"index": 5, "total": 24, "reclaimed_bytes": 104857600, "current_name": "NVIDIA Shader Cache", "status": "SUCCESS_RECYCLED"}
```

### Action Execution Result
```json
{
  "success": true,
  "total_actions": 24,
  "total_freed_bytes": 1426063360,
  "timestamp": 1730692800,
  "actions": [
    {
      "id": "cache_directx_shaders",
      "path": "C:\\Users\\user\\AppData\\Local\\D3DSCache",
      "status": "SUCCESS_RECYCLED",
      "freed_bytes": 45000000
    }
  ]
}
```

---

## 4. Verification & Testing Strategy
1. **Unit Tests**:
   - `test_system_protection_invariants`: Verify all system roots and personal directories are rejected.
   - `test_hardlink_detection`: Verify duplicate finder groups identical MFT File IDs.
   - `test_dry_run_simulation`: Verify dry run computes accurate reclaim without moving files.
   - `test_maintenance_tasks`: Verify RAM trimming and DNS flushing return valid status codes.
2. **Integration Tests**:
   - Create mock temporary directory fixture with dummy cache files.
   - Run plan execution against fixture, verify safe recycle/cleanup.
3. **QA & UI Tests**:
   - Verify web dashboard endpoints `/api/action/execute` and `/api/action/maintenance` return expected JSON payloads.
