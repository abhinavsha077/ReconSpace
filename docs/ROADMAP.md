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

### Phase 2 — Application Caches & Interactive Visual Disk Tree
*Goal: Provide dedicated one-click application cache cleaners and replace static SVG Space Lens bubbles with an interactive hierarchical visual disk tree.*
*Estimated Effort: 2-3 sessions*

#### What's New
- **Application Cache Cleaners**:
  - Web Browsers: Chrome, Edge, Brave, Firefox (ShaderCache, GPUCache, Service Worker cache, Code Cache).
  - Developer Tools: `npm cache clean`, `pip cache purge`, VS Code workspaceStorage, `.gradle/caches`, cargo target caches.
  - Social & Media: Discord, Spotify, Slack Electron caches.
  - Gaming: DirectX Shader Cache (`%LocalAppData%\D3DSCache`, `%LocalAppData%\NVIDIA\DXCache`), Steam download cache.
- **Dual UI Placement**:
  - Inside **Cleanup**: Dedicated "Application Caches" group with bulk clear.
  - Inside **Applications**: Per-app "Clear Cache" button directly on each software card.
- **Interactive Visual Disk Tree**:
  - Replace static 4x2 SVG bubble grid with a modern hierarchical bar tree.
  - Proportional percentage allocation meters, interactive breadcrumb path navigation, subfolder drilldown, and quick actions ("Inspect", "Reveal in Explorer", "Add to Cleanup").

#### Task Checklist
- [ ] Add application cache detection collectors to `App/reconspace/windows_collectors.py`
- [ ] Expose application cache items under `REPORT.app_caches` in `App/reconspace/report.py`
- [ ] Add per-app "Clear Cache" button to Applications manager in `App/reconspace/webapp.py`
- [ ] Rebuild `space-lens.js` with hierarchical proportional bar tree and folder drilldown
- [ ] Add unit & integration tests in `App/tests/test_app_caches.py`

---

### Phase 3 — ReviOS / WinUtil Windows Debloat & System Tweaks Hub
*Goal: Deliver clean, one-click in-app toggles with instant rollback to strip Windows of telemetry, background ads, Start menu suggestions, and Edge bloat.*
*Estimated Effort: 2-3 sessions*

#### What's New
- **System Debloat Hub** (dedicated tab under Performance / Optimization):
  - **Disable Bing in Start Search**: Sets `BingSearchEnabled = 0`, `DisableSearchBoxSuggestions = 1`. Eliminates web ads in Windows search.
  - **Disable Telemetry & Diagnostics**: Disables `DiagTrack` (Connected User Experiences and Telemetry) service and CEIP registry keys.
  - **Disable Lockscreen Ads & Consumer Suggestions**: Sets `DisableWindowsConsumerFeatures = 1` and disables lock screen tips.
  - **Disable Edge Background Preloading**: Disables Edge startup boost and background process persistence.
  - **Disable Activity History & Location Tracking**: Disables Windows timeline data collection.
- **Safety & Rollback Engine**:
  - Automatically exports `.reg` backup before applying any tweak.
  - "Revert to Windows Default" button on every toggle card for instant 1-click restore.

#### Task Checklist
- [ ] Create `App/reconspace/debloat.py` managing safe registry tweaks and `.reg` backups
- [ ] Implement `GET /api/debloat/status` and `POST /api/debloat/apply` in `webapp.py`
- [ ] Design Debloat Hub UI with toggle cards, current status indicators, and restore buttons
- [ ] Write comprehensive unit tests with registry mocks in `App/tests/test_debloat.py`

---

### Phase 4 — CleanMyMac-Style Maintenance & System Care
*Goal: Replicate CleanMyMac's Speed & Maintenance pillars for Windows.*
*Estimated Effort: 2 sessions*

#### What's New
- **RAM Flush / Working Set Trim**: Calls Win32 `EmptyWorkingSet` across idle background processes to immediately relieve physical RAM pressure.
- **DNS Cache Flush**: Executes `ipconfig /flushdns` with instant feedback.
- **Windows Search Index Rebuild**: One-click repair for corrupted Windows Search indexes.
- **System File Integrity**: Guided triggers for `sfc /scannow` and DISM Component Store cleanup (`dism /online /cleanup-image /restorehealth`).
- **Context Menu Cleaner**: Detect and disable orphaned Explorer context menu shell extensions.

---

## 4. Execution Plan Summary

| Phase | Core Objective | Key Deliverable | Status |
|---|---|---|---|
| **Phase 1** | UI Frame Lock + Bulk Review + Safe Cleaner | 100vh app shell, master Select All, Win32 Recycle Bin executor | **Complete (226 tests pass)** |
| **Phase 2** | App Caches + Interactive Disk Tree | Browser/Electron/Dev cache clearing, hierarchical disk tree | **Planned (Next)** |
| **Phase 3** | ReviOS / WinUtil Debloat Hub | Telemetry stripping, ad disabling, 1-click registry rollback | **Planned** |
| **Phase 4** | CleanMyMac System Maintenance | RAM flush, DNS flush, DISM/SFC health repairs, context menu manager | **Planned** |
