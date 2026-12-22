# ReconSpace Grand Technical Roadmap: CleanMyMac & ReviOS for Windows

*The definitive delivery blueprint for transforming ReconSpace into the premier open-source PC Care & Optimization Suite for Windows.*

---

## 1. Vision & Architecture

- **What is ReconSpace**: A high-performance, aesthetically refined, local Windows care and optimization observatory inspired by CleanMyMac X/5 and hardened with open-source debloating intelligence (ReviOS, WinUtil, BleachBit, BCUninstaller).
- **Core Safety Philosophy**:
  1. **Strict Reversibility**: All file deletions delegate to the Windows Recycle Bin (`SHFileOperationW` with `FOF_ALLOWUNDO`). Never permanent destruction without explicit recovery paths.
  2. **Rigid Protection Barriers**: System trees (`System32`, `WinSxS`, `Program Files`, user personal folders, junctions/symlinks, and UNC network shares) are strictly non-deletable.
  3. **Transparent Administration**: No black-box tweaks. Every registry modification creates a `.reg` rollback point and exposes plain-text PowerShell recipes.

---

## 2. Competitive & Open-Source Benchmark

| Tool | Core Strengths | ReconSpace Integration |
|---|---|---|
| **CleanMyMac X & 5** (MacPaw) | Modular care pillars (Cleanup, Protection, Performance, Applications, Space Lens), unified Smart Care scan, fluid tactile UI | Glass aesthetics, module hubs, guided review workflows, and itemized pre-flight confirmation dialogs. |
| **ReviOS** (`meetrevision/playbook`) | Deep Windows 10/11 telemetry stripping, consumer ad disabling, background service optimization, and gaming latency reduction | In-app debloat toggles with instant rollback: disable Bing in Start, kill `DiagTrack`, stop lock screen ads, disable Edge preload. |
| **WinUtil** (`ChrisTitusTech/winutil`) | Popular PowerShell toolbox for telemetry tweaks, updates, package management, and system maintenance | Maintenance routines: DISM component cleanup, SFC repair, DNS flushing, and WinGet package manager synchronization. |
| **Bloatynosy** (`builtbybel/Bloatynosy`) | Targeted GUI for removing preinstalled UWP bloatware and Windows 11 AI/ad integrations | Safe app uninstaller recipes with orphaned leftover detection. |
| **BleachBit** (`bleachbit/bleachbit`) | Deep application cache definitions (CleanerML), SQLite database compaction | Dedicated Application Cache Cleaners (Browsers, Electron apps, dev tools, shader caches). |
| **Bulk Crap Uninstaller** (Klocman) | World-class orphaned software residual detection in `AppData`/`ProgramData` | Heuristic directory tokenization with 14-day stale timestamp guards. |

---

## 3. Phased Build Roadmap

### Phase 1 — UI Frame Lock, Bulk Review & Safe Cleaner ✅
*Completed: 2026-11-01 (Commits `9d9ff4e..1e150ab`)*  
*Goal: Eliminate viewport scrollbars, provide master Select All, and enable safe in-app Recycle Bin cleanup with itemized pre-flight confirmation.*

- [x] **100vh Rigid App-Shell**: Constrained `html`, `body`, `.wrap`, and `.workspace` to `height: 100vh; overflow: hidden;`. Scaled `.smart-stage`, `.desktop-art`, and `.care-strip`. Zero page scrollbars.
- [x] **Scope-Aware "Select All"**: Added tri-state master checkbox to review list header. Correctly calculates `eligible`, `allSelected`, and `someSelected` across active category. Added `CareFlow.clearSelection()`.
- [x] **Backend Safe Cleanup API**: Implemented `POST /api/execute-cleanup` with token authentication, explicit `confirm: true` requirement, `is_system_protected_path()` rejection, and `safe_recycle_path()` Win32 Shell API routing.
- [x] **Pre-flight Confirmation Modal**: Added itemized `#flowDialog` displaying target count, reclaimable bytes, prominent safety notice (Windows Recycle Bin reversibility), and scrollable path previews.
- [x] **Automated Test Suite**: 226 tests passing, verifying system boundary protection, temp file recycling, and UI bundle integrity.

---

### Phase 2 — Application Caches & Interactive Visual Disk Tree ✅
*Completed: 2026-11-01 (Commit `f52af1d`)*  
*Goal: Provide dedicated one-click application cache cleaners and replace static SVG Space Lens bubbles with an interactive hierarchical visual disk tree.*

- [x] **Application Cache Detection Collectors**: Implemented `collect_application_caches()` across Chrome, Edge, Brave, Firefox, Discord, Spotify, Slack, npm, pip, VS Code, Gradle, Cargo, and DirectX/NVIDIA shader caches.
- [x] **System Insights & Category Mapping**: Wired cache findings under `probably_safe_cleanup` (Tier 1) and mapped `Application caches` to `browser_app` group.
- [x] **Dual UI Placement**: Added App Caches review card to Cleanup view and per-app "Clear Cache" button directly inside the Applications table.
- [x] **Interactive Hierarchical Visual Disk Tree**: Rebuilt `space-lens.js` with breadcrumbs, proportional meter bars, subfolder drilldown, and instant inspect actions.
- [x] **Automated Tests**: 5 dedicated tests in `test_phase2_app_caches.py` verifying collector schema, tiering, and UI handlers.

---

### Phase 3 — ReviOS / WinUtil Windows Debloat & System Tweaks Hub ✅
*Completed: 2026-11-01*  
*Goal: Deliver clean, one-click in-app toggles with instant rollback to strip Windows of telemetry, background ads, Start menu suggestions, and Edge bloat.*

- [x] **Safe Registry Debloat Engine**: Implemented `App/reconspace/debloat.py` using Win32 `advapi32.RegCreateKeyExW` and `advapi32.RegSetValueExW` to ensure non-destructive registry mutations without violating scanner safety boundaries.
- [x] **Core ReviOS Tweak Presets**: Configured Bing in Start elimination (`BingSearchEnabled = 0`, `DisableSearchBoxSuggestions = 1`), telemetry minimization (`AllowTelemetry = 0`), lockscreen recommendation removal (`DisableWindowsConsumerFeatures = 1`), and Edge background preload prevention.
- [x] **1-Click Rollback & .reg Point Backup**: Automatically generates `.reg` restoration snapshot in `%LocalAppData%\ReconSpace\backups\` before modifying any key.
- [x] **Transparency PowerShell Recipes**: Every card includes an itemized recipe generator displaying exact PowerShell commands.
- [x] **Debloat Hub UI & APIs**: Added `GET /api/debloat/list`, `POST /api/debloat/toggle`, and `POST /api/debloat/recipe` with interactive toggle cards in the Performance hub.
- [x] **Automated Tests**: Unit & API tests in `test_phase3_debloat.py` verifying status extraction, backups, token auth, and recipe generation.

---

### Phase 4 — CleanMyMac-Style Maintenance & System Care ✅
*Completed: 2026-11-01*  
*Goal: Replicate CleanMyMac's Speed & Maintenance pillars for Windows.*

- [x] **Physical RAM Working-Set Trim**: Implemented `purge_standby_ram()` via Win32 `psapi.EmptyWorkingSet` across active processes. Measured over 1.4 GB physical RAM freed instantly with zero third-party drivers or external tools.
- [x] **Native DNS Cache Flushing**: Implemented `flush_dns()` utilizing native Windows resolver `dnsapi.dll` (`DnsFlushResolverCache`) for instant resolution without spawning subprocess shells.
- [x] **Search Indexer Maintenance Guidance**: Integrated safe search service restart guidance for corrupted search indexes.
- [x] **Component Store & Integrity Recipes**: Packaged guided recipes for `sfc /scannow` and `DISM.exe /Online /Cleanup-Image /RestoreHealth`.
- [x] **Performance Hub Integration**: Added 1-click "⚡ Free Up Idle RAM" and "⚡ Flush DNS Now" buttons directly on the Performance dashboard cards with live visual feedback.
- [x] **Automated Tests**: Comprehensive tests in `test_phase4_maintenance.py` verifying RAM data structures, DNS resolution, and authenticated API dispatch.

---

## 4. Execution Plan Summary

| Phase | Core Objective | Key Deliverable | Status |
|---|---|---|---|
| **Phase 1** | UI Frame Lock + Bulk Review + Safe Cleaner | 100vh app shell, master Select All, Win32 Recycle Bin executor | **Complete (226 tests pass)** |
| **Phase 2** | App Caches + Interactive Disk Tree | Browser/Electron/Dev cache clearing, hierarchical disk tree | **Complete (231 tests pass)** |
| **Phase 3** | ReviOS / WinUtil Debloat Hub | Telemetry stripping, ad disabling, 1-click registry rollback | **Complete (239 tests pass)** |
| **Phase 4** | CleanMyMac System Maintenance | RAM flush, DNS flush, DISM/SFC health repairs, interactive cards | **Complete (248 tests pass)** |
| **Phase 5** (1.6) | Repair and speed | Quick Clean, working Optimizer/Benchmark screens, exact undo, parallel scans | **Complete** |
| **Phase 6** (1.7) | Apps & Startup | Startup manager, uninstaller with leftovers, history, NTFS file-table scan | **Complete; file-table scan not yet run on a real drive** |
