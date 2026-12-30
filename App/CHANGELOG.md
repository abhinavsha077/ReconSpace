# Changelog

## Unreleased

Several of these ideas, and the list of app folders, come from [Kudu](https://github.com/AdventDevInc/kudu) (MIT). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

### Added

- **Cleanup covers far more apps.** About 120 apps, 16 Chromium browsers and 5 Firefox ones, including Steam, Epic Games, EA, Adobe, JetBrains, Unity, Claude and ChatGPT. Also used app updates, old driver installers, service logs and blue screen dumps.
- **Close an app and clean it too.** Smart Care says how much an open app holds back and can ask it to close. It works like the X button of the window and never ends an app by force.
- **Put back.** My Activity can return a whole cleanup from the Recycle Bin to where it was. It never replaces a file that is there now.
- **Leftovers of removed apps.** ReconSpace remembers which apps it has seen, and offers a folder only when it is named after one of them and the app is gone.
- **Broken shortcuts** on the Desktop, the Start menu and Quick Launch.
- **Keep.** Choose Keep next to an item and it is never suggested or cleaned again, on any page. The list is in My Activity.

### Changed

- Graphics shader caches are no longer selected for you. Games can stutter until they have rebuilt them.
- App updates are read correctly on Windows in any language, and an app with a newer copy installed beside it is left out.
- The menu shrinks to icons in small windows too. It kept its full width below 1100 pixels.
- The Windows executable now includes the pages and data it needs (`build_windows_exe.bat`).

### Safety

- Files in temporary folders are kept when anything inside was used in the last day, however deep. Before, only the first level was checked.

### Fixed

- A shared report no longer has broken placeholders when your Windows user name is a word like "Root".
- A request without a valid session now always gets its answer. Windows could drop the connection first.

## 1.9.0 — 2026-12-23

### Changed

- **Redesigned interface.** Smart Care is one board of five cards that stays on screen through the scan, the results and cleaning. Each care section opens on its own landing page and shows its results as a few large cards.
- The menu holds the six care sections, My Tools, My Activity and Settings. It shrinks to icons while you work.
- The full audit, Optimizer, Benchmark, Reports, AI Advisor and Space Lens moved to **My Tools**. History is now **My Activity**.
- Warmer colours. Blue is used only for Applications.
- New illustrations and a new logo.
- Screens change with short transitions. They follow the Windows reduced-motion setting and the Motion setting in ReconSpace.
- During a scan each card is marked done when its own checks finish, and cleaning shows which items have been handled.
- The Windows app draws its own background instead of using acrylic glass.

### Fixed

- Some selected buttons in AI Advisor had text too close to their background colour to read.

## 1.8.0 — 2026-12-22

### Added

- **Smart Care**, the new first page. It checks temporary files, app caches and logs, finds large, old and duplicate files, and shows Defender status, app permissions and app updates. No whole-drive audit is needed.
- **Windows app and installer** (`Desktop/`). ReconSpace runs in its own window, and Python does not need to be installed.
- Before cleaning, Smart Care lists every location it will touch, and warns about signing out, clearing history, OneDrive files and a Recycle Bin that is too small.

### Changed

- New look. Each section has its own colour and illustration, and its landing page has one Scan button that runs Smart Care and opens that section. The full audit is a link beside it.
- The menu is grouped into the six care sections and Tools. Display controls moved to Scan settings.
- Pages fit the window down to 980x640. Long lists scroll inside their own panel.
- Smart Care replaces Quick Clean in the menu. The Quick Clean page still opens at `#quick`, and `reconspace clean` is unchanged.
- `--port 0` asks for any free port.

### Safety

The Smart Care first published as 1.5.0 on GitHub was rebuilt on the 1.7 cleaner:

- Everything goes to the Recycle Bin. That version deleted caches permanently.
- Emptying the Recycle Bin is never selected for you and always asks separately.
- One copy of a file stays even when it is picked in several lists.
- A file that was just copied or unpacked is treated as new, even if its modified date is old.
- Caches of open apps are left alone, and files that changed after the scan are skipped.
- Closing the Windows app no longer stops uninstallers and updates it opened.

## 1.7.0 — 2026-12-13

### Added

- **Apps & Startup** page. Choose what starts with Windows, using the same switches as Task Manager, so nothing is deleted. Covers registry entries, Startup folders and Store apps.
- Uninstall desktop and Store apps. Desktop apps are removed by their own uninstaller. Afterwards ReconSpace can find folders named exactly after the app and move them to the Recycle Bin.
- **History**: every cleanup, uninstall and setting change, with the space really freed.
- When run as administrator on a hard disk, a whole-drive audit reads the NTFS file table instead of opening every folder. Its result is compared with Windows' own listing, and the normal scan is used if they differ. Earlier documents listed this as finished; only drive statistics existed.

### Changed

- Quick Clean shows results as they are measured. The first results took about 10 seconds when a large developer cache was present, and now take under one.
- Hard-disk scans list more folders at once, about a quarter faster when measured.

### Fixed

- The AI Advisor asked for a retired Claude model with a setting current models reject, and for an old Gemini model. Both were updated, along with the OpenAI default, and the time limit was raised.
- Refused or cut-off Claude answers are explained instead of failing with a parsing error.
- The Gemini key is sent in a header, not in the web address.
- Switching AI provider clears the key, model and address of the previous one, so they are never sent to another company.
- Visual Studio Code's own cache is suggested like other app caches.

## 1.6.0 — 2026-12-13

### Fixed: cleaning

- Cleaning a duplicate group sent **every** copy to the Recycle Bin, including the original. One copy is now always kept, checked in both the page and the server.
- The review screen could recycle an installed app's program folder, a startup entry's file or a whole top-level folder. Those rows are now plan-only.
- The cleaner did not recognise NTFS junctions, and accepted AppData roots, browser profiles, credential folders, other users' files, and folders containing ReconSpace or Windows itself.
- Files too large for the Recycle Bin, or on drives where it is off, would have been deleted permanently. They are now left alone.
- "User temporary files" could not be cleaned, because one open file blocked the whole folder. TEMP is now emptied item by item. Windows Temp, Update downloads and error reports were always refused and now work for administrators.
- The page said space was "freed" when files had only moved to the Recycle Bin. It now says so, and offers to empty it.
- Open apps are detected by whole folder names; before, any path containing "code" counted as VS Code.

### Fixed: optimizer and undo

- Optimizer, Benchmark, debloat toggles and maintenance buttons failed on every click, because the page sent an empty or undefined session token.
- The server ignored `confirm`, and treated an empty selection as "apply everything". Both are now refused.
- An edited plan could write any registry value. Only ReconSpace's own catalog is executed now.
- The classic context menu tweak wrote a value literally named "(Default)" and had no effect.
- Undo saved only after everything finished, corrupted binary and expandable values, reported success when steps failed, and accepted any file path. All fixed.
- Setting services to Manual switched disabled ones, such as Remote Registry, back on. Services are never made to start more often.
- The pagefile change is blocked when it could fill the system drive or when the pagefile is already on another drive.
- Debloat undo now restores the previous state. It used to write a guessed default, and its .reg backups could not be imported.
- "Restart Windows Search" and "TRIM" reported success without doing anything. The Intune export crashed, and its scripts set an invalid pagefile path.
- Settings that need no administrator rights can be applied without them.

### Fixed: findings

- Hard links were never detected on Windows, and duplicate totals always showed 0.
- Cursor chat history, Ollama model manifests and Hugging Face models were labelled safe to clean. They no longer are.
- Installer and archive matching no longer pairs files on coincidental words. Drives on dynamic disks are recognised as hard disks.

### Added

- Quick Clean page and `reconspace clean`, covering every browser profile.
- Empty Recycle Bin with its own confirmation, quick-fix buttons, and "Restart as administrator".

### Faster

- Folders are listed on several threads, per-file work is reduced, and Windows checks run in parallel during the disk scan.
- Storage checks reuse the scan instead of walking the drive five more times.
- The Optimizer detects hardware natively instead of starting PowerShell.

### Removed

- The unused all-users registry writer, which changed other accounts without an undo record.

## 1.5.0 — 2026-11-04

### Reversible System Optimizer, Action Engine, and Fleet Remediation Suite

- **Reversible Action Engine (`reconspace.actions`)**:
  - Implemented modular, pre-flight safety gated action execution engine for Windows.
  - Preflight safety checks verify Administrator elevation, battery charge level (minimum 20% required for laptop battery safety), and create automatic Windows System Restore Points (`Checkpoint-Computer`) and fallback registry hive exports (`reg.exe export`).
  - Cryptographic inverse rollback ledger (`ReversibleLedger`) records exact pre-existing states and compiles LIFO inverse rollback actions with SHA-256 signature integrity verification.
  - Added 1-click rollback functionality: restoring modified registry values, restoring previous service startup types, and tracking ledger history.
- **Hardware-Aware System Tuning (`reconspace.actions.system_tuning`)**:
  - Dynamic hardware profiling detecting physical RAM in bytes, SSD vs HDD media, and Laptop vs Desktop form factors.
  - Dynamically configures `SvcHostSplitThresholdInKB` to match physical RAM, preventing service crash cascades without excessive memory consumption.
  - Sizes `PagingFiles` directly in registry based on SSD/HDD and RAM characteristics without relying on fragile WMI Win32_PageFileSetting.
  - Disables desktop hibernation to reclaim GBs while preserving laptop battery hibernation.
  - Applies system responsiveness, long paths enablement, HAGS GPU scheduling, and network throttling optimizations.
- **Protected Service Management (`reconspace.actions.service_manager`)**:
  - Safe configuration of background telemetry and superfluous services (`RetailDemo`, `DiagTrack`, `XboxGpuSqm`, `AppVClient`).
  - Strictly preserves security and system invariants: protected list covers `WinDefend`, `AppIDSvc`, `RpcSs`, `EventLog`, `MpsSvc`, etc.
  - Graceful handling of access-denied services without crashing or stalling.
- **Debloat & Multi-User Registry Tweaks (`reconspace.actions.debloat_registry`)**:
  - Restores classic context menu (`InprocServer32`), enables Taskbar End Task, sets Explorer to "This PC", disables Bing search, disables Windows Recall AI capture, and disables Content Delivery Manager ads.
- **Safe Disk Cleanup & Office Immunity (`reconspace.actions.disk_cleanup`)**:
  - DISM component store cleanup (`/Online /Cleanup-Image /StartComponentCleanup`) with 30-minute safety timeout.
  - User crash dumps, delivery optimization logs, and browser shader cache cleanup.
  - Strict immunity for `OfficeFileCache` to prevent Microsoft 365 / OneDrive unsynced file loss.
  - All file cleanup delegates to Windows Recycle Bin via `SHFileOperationW` with `FOF_ALLOWUNDO`.
- **Fleet Intune Proactive Remediation Exporter (`reconspace.actions.intune_exporter`)**:
  - Compiles standalone `Detection.ps1` and `Remediation.ps1` with exit code contracts (0 for compliant, 1 for detection failure / remediation needed).
  - Bundles scripts with a comprehensive `DEPLOYMENT_GUIDE.md` into an exportable ZIP ready for Microsoft Intune / Endpoint Manager.
- **UI & CLI Integration**:
  - Added interactive "Optimizer" rail item with real-time hardware status hero card, category filters, live search, item selection checkboxes, dry-run simulation, execution progress drawer, and rollback history viewer.
  - Added CLI `reconspace optimize` subcommand with `--dry-run`, `--confirm`, `--items`, `--rollback`, and `--export-intune`.
  - Added authenticated backend endpoints `/api/actions/plan`, `/api/actions/apply`, `/api/actions/rollback`, `/api/actions/ledgers`, and `/api/actions/export-intune`.


- Researched official Smart Care, Applications and My Clutter workflows; saved CARE_FLOW_PLAN.md before implementation.
- Added focused module summaries, category review, bounded 60-row pagination, search, an evidence inspector and cross-category selection.
- Added explicit scan-scope/depth confirmation, review-plan confirmation and a receipt with repeat download. Plans are local documents, not cleanup execution.
- Home cards lead directly to grouped review; technical evidence remains accessible behind Advanced evidence.
- Protected cleanup findings are inspect-only. Cancelled or failed scans restore earlier reports and selection; successful module scans return to that module with a matching URL.
- Preserved original graphite/blue/mint artwork and motion, with responsive review layouts and reduced-motion support.

## 1.3.0 — 2026-10-05

- Researched MacPaw's Smart Care, 3D/parallax design, Space Lens interaction and accessibility guidance; saved a complete experience plan.
- Added five original transparent glass illustrations, graphic-led module welcomes and results, real-phase scan artwork, pointer parallax, directional zoom/fade stages and a sliding sidebar marker.
- Added an accessible linked storage bubble map with retained-evidence drill-down and breadcrumbs. No fabricated filesystem nodes or cleanup claims.
- Added tab-scoped refresh session recovery, persistent motion preferences, hidden-tab animation pausing, and eliminated stacked legacy animation/reflow.
- Preserved the graphite/icy-blue/mint palette and existing read-only audit engine, exports, tabs and AI Advisor.

## 1.2.0 — 2026-10-05

- Rebuilt the complete visual system around a focused welcome → audit → review experience: graphite surfaces, icy-blue/mint accents, original generated desktop artwork, and a coherent vector icon family. Purple was removed following user review.
- Dedicated scanning spotlight and results overview, functioning module navigation, packaged local artwork, restrained zoom/fade transitions, zoom controls, and reduced-motion support.
- Fixed hidden-tab keyboard navigation and report-import summary refresh; retained the existing audit engine, detailed module hubs, exports, and AI Advisor.
- Shipped the same UI in App, portable PYZ, and complete ZIP. See CARE_UI_QA.md for verification and limitations.

## 1.1.0 — 2026-10-03

### Open-Source System Intelligence Deepening & AI Audit Advisor

- **AI Audit Advisor (`reconspace.ai_advisor`)**:
  - Multi-provider architecture supporting OpenAI, Anthropic Claude, Google Gemini, Ollama local models, and offline deterministic heuristic analysis with zero runtime external dependencies (Python 3.11+ stdlib only via `urllib.request`).
  - Automatic report sanitization and PII redaction (`build_advisor_prompt`) transforming sensitive user paths, tokens, and system names into generic environment placeholders.
  - High-signal context condensation (`build_condensed_audit_context`) synthesizing storage, memory load, Defender state, crash dumps, delivery cache, and system internals.
  - Structured advisor schema outputting an overall System Wellness Score (0–100), Critical Actions, Quick Wins, Safety Warnings (guarding virtualenvs, WinSxS hardlinks, WSL VHDX files), and Architectural Explainers.
  - Safe inspection commands and recipes for one-click operator review.
- **Deepened Open-Source Windows Telemetry (`reconspace.windows_collectors`)**:
  - `collect_hibernation_pagefile_intelligence`: Dism++ inspired analysis checking `hiberfil.sys` sizing and calculating ~50% RAM disk savings via Windows reduced hibernation mode (`powercfg /hibernate /type reduced`).
  - `collect_delivery_optimization_status`: Windows Update peer-to-peer distribution cache sizing and upload bandwidth metrics (`Get-DeliveryOptimizationPerfSnap`).
  - `collect_battery_power_health`: Mobile/desktop power diagnostics via CIM `Win32_Battery` reporting charge percentage, wear levels, and AC connected states.
  - `collect_network_adapters_telemetry`: Glances/Stacer style network adapter inventory reporting active interfaces, link speeds, and interface types via `Get-NetAdapter`.
  - `collect_crash_dumps_inventory`: Forensic memory and user crash dump sizing across `%SystemRoot%\MEMORY.DMP`, minidumps, and `%LocalAppData%\CrashDumps`.
  - `collect_recycle_bin_metrics`: PrivaZer inspired volume-level Recycle Bin sizing via Win32 `SHQueryRecycleBinW` with robust directory walk fallback.
- **Web UI & CLI Integration**:
  - Added CLI `ai-review` subcommand supporting `--provider`, `--api-key`, `--model`, `--endpoint`, `--prompt-only`, `--json`, `--output`, and `--no-redact`.
  - Integrated dedicated AI Advisor view into the Web UI with live provider configuration, prompt inspection, wellness score meter, recommendation filter pills, and Markdown/JSON export.
  - Deepened Cleanup and Performance Hubs with cards and telemetry for the new open-source collectors.
  - Added backend endpoints `POST /api/ai-review` and `GET /api/ai-prompt`.
- **Safety & Quality**:
  - Full adherence to read-only scanner invariant verified by `test_safety.py`.
  - Expanded test suite to 158 tests passing at 100%.

## 1.0.0 — 2026-10-02

### Production Safe-Execution Runner & Milestone Release

- **Cryptographic Manifest Integrity**: Added SHA-256 plan manifest hashing (`compute_manifest_hash`) and tamper verification (`verify_plan_manifest`) to protect against unauthorized modifications or disk drift.
- **Strict Safe-Execution Runner**: Implemented `execute_approved_plan` in `reconspace.runner`:
  - Enforces `is_system_protected_path` boundary guards covering system roots, Windows directories, user profiles, and critical system volumes.
  - Restricts automated actions strictly to `probably_safe_cleanup` items; rejects `manual_review` or unsafe items.
  - Dry-run simulation enabled by default; requires explicit `--confirm` flag for live execution.
  - Win32 Recycle Bin execution via `ctypes.windll.shell32.SHFileOperationW` with `FOF_ALLOWUNDO` to ensure complete reversibility.
- **CLI Execution Command**: Added `reconspace execute-plan` subcommand supporting dry-run inspection, selected item approval, and safe execution.
- **Milestone Verification**: Complete test suite expanded to 135 tests passing with 0 failures, maintaining 100% compliance with read-only audit engine safety invariants.

## 0.9.0 — 2026-10-02

### Advanced Persistence & Windows Servicing Intelligence

- **Extended Persistence Auditing**: Added `collect_extended_persistence` for Explorer Context Menu handlers (`*`, `Directory`, `Folder`), `AppInit_DLLs`, Winlogon Shell/Userinit entries, and Browser Helper Objects (BHOs) with CLSID resolution and user-writable path detection.
- **NTFS Alternate Data Streams (ADS)**: Added `collect_alternate_data_streams` using Win32 `FindFirstStreamW`/`FindNextStreamW` to detect Zone.Identifier (Mark-of-the-Web) tags and hidden data streams.
- **WinSxS Hardlink Deduplication Delta**: Enhanced DISM Component Store analysis to compute the delta between Explorer-reported virtual sizes and actual allocated physical bytes, eliminating deceptive reclaim estimates.
- **Windows Update & Delivery Cache**: Added `collect_windows_update_cache` auditing SoftwareDistribution `Download` and `DataStore` directories, Delivery Optimization cache, and service statuses for `wuauserv`, `bits`, and `dosvc`.

## 0.8.0 — 2026-10-02

### Accelerated Traversal & Package Manager Catalog

- **Win32 NTFS Volume & MFT Metadata**: Added `reconspace.ntfs` module querying NTFS volume parameters, MFT record sizes, cluster geometries, and USN Journal metadata via `DeviceIoControl` (`FSCTL_GET_NTFS_VOLUME_DATA`, `FSCTL_QUERY_USN_JOURNAL`).
- **WinGet Catalog Correlation**: Added `collect_winget_catalog_correlation` parsing `winget list`, tracking package versions, detecting available upgrades, and surfacing copyable upgrade commands.
- **Multi-Browser Extension Auditing**: Added `collect_browser_extensions` parsing manifest data across Chrome, Edge, Brave, and Firefox, classifying extensions into high, medium, and low risk profiles based on sensitive permissions (e.g. `<all_urls>`, `webRequest`, `nativeMessaging`).
- **RAM Working Set Trimming**: Added non-invasive Win32 `EmptyWorkingSet` memory optimization guidance to the Performance Hub.

## 0.7.0 — 2026-10-02

### CleanMyMac for PC Architecture & Open-Source Tool Synthesis

- Implemented four Care Pillars on Overview (`cleanup`, `protection`, `performance`, `applications`) linking directly to module hubs.
- Added 5 dedicated Module Hubs (`cleanup_hub`, `protection_hub`, `performance_hub`, `applications_hub`, `clutter_hub`) with interactive visual telemetry, metrics, and copyable Microsoft PowerShell inspection recipes.
- Added pre-scan module cards (`getPreScanHub`) enabling full navigation and orientation before initiating an audit.
- Added non-invasive Win32 physical RAM load & pagefile pressure collector via `ctypes` `GlobalMemoryStatusEx` with zero-safe arithmetic guards.
- Added Windows Defender security posture collector auditing real-time protection, signature definition currency, and threat detections via CIM.
- Added Windows ConsentStore hardware privacy permissions collector auditing webcam, microphone, location, and notification listeners across Desktop and Packaged UWP applications.
- Added browser profile footprint collector measuring SQLite databases and cache storage across Chrome, Edge, Brave, and Firefox.
- Added orphaned AppData/ProgramData leftover collector inspired by Bulk Crap Uninstaller heuristics with token normalization, running process cross-checks, and a 14-day stale cutoff to eliminate false positives on active developer tools.
- Added Space Lens interactive proportional folder map and multi-tier Large & Old Files filter bar (>1 GB, 500 MB, >1 year, 6 months, archives, media).
- Added 8 standard administrative PowerShell maintenance and performance recipes (DNS flush, SSD TRIM, DISM component store analysis, SFC integrity, search indexer repair, WER dumps, Delivery Optimization).
- Published comprehensive comparative research and Grand Plan roadmap in `RESEARCH_AND_ROADMAP.md`.
- Expanded automated test suite to 119 unit and safety regression tests.

## 0.6.1 — 2026-10-02

- Rebuilt the portable application and complete release with the repaired UI.
- Added working module navigation, page history, scan settings, and contextual report tabs.
- Refined desktop and compact layouts and removed decorative window controls.
- Displayed the UI build identifier to distinguish this release from older v0.6 packages.

## 0.6.0 — 2026-09-28

### Decision guidance and depth transparency

- Added a plain-language post-scan decision brief with free-space state, evidence quality, actionable counts, and a concrete next step.
- Added an in-dashboard plan-only workflow that separates probably-safe candidates, manual-review candidates, and protected/developer/cybersecurity tooling.
- Added an eight-domain depth ledger covering the storage map, Windows recovery/storage, apps/toolchains, virtualization, persistence, activity/ownership, trust/permissions, and rule/duplicate evidence.
- Made selected-root filesystem scope versus host-wide Windows inventory explicit in the dashboard, Markdown report, JSON/Markdown approval plans, and coverage view.
- Added honest non-additive estimates for path, duplicate, application, and platform opportunities throughout the guided plan.
- Fixed Windows limited-codepage consoles failing after a successful scan when Markdown contained unsupported symbols.
- Stopped scheduled-task COM handlers and bare commands from becoming project-relative missing-binary findings; reduced built-in Microsoft task noise while retaining high-signal user-writable/encoded/temp-path warnings.
- Replaced per-process WMI owner calls with bounded batched task-list correlation, cutting the observed process phase from roughly two minutes to about 36 seconds on the validation host.
- Protected Microsoft Edge and WebView2 from being counted as ordinary uninstall reclaim opportunities.
- Added regression coverage for scope guidance, depth-domain status, decision UI, plan UI, richer Markdown, and console-safe output.

## 0.5.0 — 2026-09-28

### Dashboard redesign

- Rebuilt the browser UI as a high-contrast Windows storage observatory with a permanent product rail, focused scan composer, and responsive mobile layout.
- Added a radar-style audit-state visualization and made seven pipeline stages, current work, progress, elapsed time, and engine state visible without opening a log.
- Replaced the crowded horizontal results tabs with a sticky vertical audit map on desktop and a swipeable strip on mobile.
- Restyled metrics, findings, tables, category summaries, charts, controls, empty states, and exports into one cohesive visual system.
- Added arrow-key, Home, and End navigation for result tabs; made category cards keyboard-operable; added visible focus and reduced-motion behavior.
- Embedded a local data-URI favicon and reduced completed/idle status polling from 800 ms to 2.4 seconds.
- Validated desktop and mobile layouts, live audit completion, result navigation, console output, and network responses in a real Chromium browser.

## 0.4.2 — 2026-08-31

### Reliability and release integrity

- Extended cooperative cancellation from filesystem and duplicate hashing into every subsequent audit phase, with cancellation checks between optional inventory commands and trust/ACL batches.
- Bounded CLI report loading to 256 MiB, rejected non-finite JSON, and validated all known list-section row shapes before comparison, query, trend, plan, validation, redaction, or export processing.
- Bounded browser comparison imports to 64 MiB and 100,000 relevant rows per section, added structural validation, and labeled the file input for assistive technology.
- Added friendly CLI error handling and strict TCP-port and duplicate-threshold bounds, including rejection of inverted duplicate minimum/maximum ranges.
- Made complete-release builds reject any shippable project file missing from `RELEASE_MANIFEST.txt`, duplicate manifest paths, and links/junctions that could package content outside the release tree.
- Added an atomic release-manifest updater/checker so intentional release changes can be reproduced without hand-editing hashes.
- Added regression tests for every boundary above.

## 0.4.1 — 2026-08-31

### Usability and hardening

- Associated dashboard labels with their controls and added tab, status, progress, and alert semantics for keyboard and assistive-technology users.
- Replaced silent dashboard request failures with actionable expired-session, disconnected-service, scan-start, and cancellation messages.
- Added useful empty states for evidence tables and prevented duplicate scan submissions while the request is being accepted.
- Rejected non-string paths, null-byte/oversized paths, and non-finite JSON numbers at the local API boundary.
- Added same-origin resource, frame-denial, and browser permissions security headers.
- Made the Windows launcher fall back to a compatible `python` executable when the `py` launcher is unavailable and forward optional serve arguments.
- Added a reproducible, dependency-free portable `.pyz` builder that excludes local bytecode caches and replaces the output atomically.
- Added a manifest-verifying complete-release ZIP builder so the distributed source and portable package cannot silently drift apart.
- Added regression coverage for the accessibility, validation, connection-error, empty-state, and security-header changes.
- Removed `platform.py` calls from `doctor`; on a cold Python 3.14 Windows runtime, `platform.system()` could internally execute `ver`, contradicting the diagnostic's no-external-command guarantee.

## 0.4.0 — 2026-08-17

### Research-driven capabilities

- Added validated declarative JSON rule packs inspired by extensible cleaner-rule ecosystems, but restricted to metadata classification with no action or execution fields.
- Added explicit keep/protected paths that remain visible while reclaim values are zeroed and safe labels are downgraded.
- Added a report query language with size/age/numeric comparisons, substring, regex, OR groups, sorting, selected columns, and table/JSON/CSV output.
- Added explicit multi-report growth and capacity trend analysis with consistency, same-volume, timestamp, and major-resize checks.
- Added selected owner/ACL evidence, local Authenticode metadata, optional SHA-256 trust evidence, active-process context, and Prefetch metadata.
- Added storage reliability, richer Docker/WSL/Hyper-V, BitLocker, storage-pool, driver-store, and runtime/package-tool inventory.
- Added application footprint/ownership graph linking applications to related paths, active processes, startup entries, services, tasks, and execution evidence.
- Added a conservative audit coverage/evidence-quality score with explicit non-applicability semantics.
- Added static, self-contained, no-script HTML evidence export with optional redaction.
- Expanded CSV export to 16 evidence tables for schema-v4 reports.

### Correctness and safety fixes

- Fixed custom file rules being silently limited to a hard-coded extension allowlist; validated rule requirements now influence a bounded large-file metadata-retention threshold.
- Added explicit metadata-candidate eligibility/retention/omission metrics and coverage warnings.
- Fixed rule-derived file/folder reclaim findings being omitted from the conservative path total because they used a generic scope label.
- Fixed Windows `MEMORY.DMP` reclaim evidence inheriting stale allocated-size data from a previously classified file.
- File reclaim now prefers allocated bytes and treats a single hard-link path as zero guaranteed physical reclaim.
- Improved rule candidate indexing, nearest-project-marker lookup, `match_mode=any|all`, and validation without mutating caller JSON.
- Preserved Windows backslashes in unquoted report queries; fixed mixed-type sorting and missing-value ordering; bounded regex length.
- Disabled capacity forecasts for inconsistent total/used/free counters or material capacity changes.
- Improved collector applicability so missing optional/platform tools do not reduce coverage as failures.
- Improved cross-machine redaction and scrubbed common CLI/API-key/password/token/bearer/URL-credential forms.
- Added escaping and a restrictive Content Security Policy to static HTML output.
- Preserved strict no-execution behavior in plans, dashboard APIs, rules, and platform collectors.

### Verification

- Expanded to 72 automated tests under both `unittest` and `pytest`.
- Added a 2,520-file full-pipeline synthetic acceptance run covering scan, duplicate/hard-link handling, stateful-file policy, rule packs, keep policy, query, validation, approval plan, 16-table CSV export, redaction, static HTML, comparison, and trend forecasting.
- Added a separate 50,000-file traversal stress run with bounded-memory sanity measurements.
- Continued source-level destructive-API/command regression checks and localhost dashboard route/security checks.

## 0.3.0 — 2026-08-17

- Added logical/allocated-size evidence, hard-link-aware duplicates, cloud/stateful hashing policy, conservative overlap accounting, improved persistence/system collectors, report validation, CSV export, privacy copy, and native-Windows validation guidance.

## 0.2.0 — 2026-08-17

- Added scan profiles, cancellation, age/extension summaries, project context, Windows deep collectors, comparison, approval-plan export, and redesigned localhost dashboard.

## 0.1.0

- Initial read-only filesystem/application audit MVP.
