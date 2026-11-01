# ReconSpace: UI Frame Lock, Bulk Review, Reversible Safe Cleaner & ReviOS Optimization Design

**Document:** Design Specification  
**Date:** 2026-11-01  
**Status:** Approved  
**Author:** Pair Programming Session  

---

## 1. Overview & Goals

ReconSpace 1.4 provides comprehensive Windows system reconnaissance and guided review. This design delivers four targeted improvements:
1. **Viewport & Frame Layout Optimization**: Eliminate vertical and horizontal page scrollbars across all screen resolutions by establishing a rigid 100vh app-shell with internal scroll containers.
2. **Review Plan Multi-Selection & "Select All"**: Provide a scope-aware master checkbox and bulk toggle across eligible findings in the active category.
3. **In-App Safe Cleanup Execution**: Connect the UI to a new backend endpoint (`POST /api/execute-cleanup`) executing via Windows Recycle Bin (`SHFileOperationW` + `FOF_ALLOWUNDO`) after an itemized pre-flight confirmation modal.
4. **Product Roadmap (Phases 2 & 3)**: Detail application cache cleaners (browsers, dev tooling, Discord/Spotify), modern interactive disk tree (replacing static SVG bubbles), and ReviOS/WinUtil-style Windows debloat toggles with instant rollback.

---

## 2. Phase 1 Technical Architecture

### 2.1. UI Frame & App-Shell (100vh Rigid Shell)

#### Layout Structure
```
+---------------------------------------------------------------------------------+
| HTML, BODY (100vh, overflow: hidden)                                            |
| +-------------------+---------------------------------------------------------+ |
| | .hero             | .workspace (100vh, display: flex, flex-direction: col)  | |
| | (220px fixed,     | +-----------------------------------------------------+ | |
| |  100vh,           | | .workspace-head (fixed height, 42px)                | | |
| |  overflow-y:      | +-----------------------------------------------------+ | |
| |  auto)            | | Content Stage (flex: 1, min-height: 0,              | | |
| |                   | |                overflow-y: auto / hidden on Home)   | | |
| |                   | |  - #scanComposer (Smart Audit: fitted, no scroll)   | | |
| |                   | |  - #flowContent (.flow-manager: 3-column flex grid) | | |
| |                   | |  - #summary (Reports / Advanced evidence)           | | |
| |                   | +-----------------------------------------------------+ | |
| +-------------------+---------------------------------------------------------+ |
+---------------------------------------------------------------------------------+
```

#### CSS Rules (`App/reconspace/assets/care.css`, `experience.css`, `care-flow.css`)
- Root viewport constraints:
  ```css
  html, body {
    height: 100vh;
    max-height: 100vh;
    margin: 0;
    padding: 0;
    overflow: hidden;
  }
  .wrap {
    height: 100vh;
    max-height: 100vh;
    display: flex;
    overflow: hidden;
    position: relative;
  }
  .hero {
    height: 100vh;
    flex: 0 0 220px;
    width: 220px;
    overflow-y: auto;
    overflow-x: hidden;
  }
  .workspace {
    height: 100vh;
    max-height: 100vh;
    flex: 1 1 0%;
    min-width: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    padding: 18px 30px;
    box-sizing: border-box;
  }
  ```
- Smart Audit scaling:
  ```css
  body[data-page="home"] .workspace {
    overflow: hidden;
    justify-content: space-between;
  }
  .smart-stage {
    min-height: 0;
    max-height: 48vh;
    padding: 10px 10px 0;
  }
  .desktop-art {
    max-height: 38vh;
    width: auto;
    object-fit: contain;
  }
  .care-strip {
    padding: 10px 0 0;
  }
  ```
- Review Flow Grid (`.flow-manager`):
  ```css
  .flow-manager {
    height: calc(100vh - 120px);
    max-height: calc(100vh - 120px);
    display: grid;
    grid-template-columns: 190px minmax(320px, 1fr) 300px;
    grid-template-rows: 1fr auto;
    overflow: hidden;
  }
  .flow-item-list {
    flex: 1 1 0%;
    min-height: 0;
    overflow-y: auto;
    max-height: none;
  }
  .flow-inspector {
    height: 100%;
    overflow-y: auto;
    max-height: none;
  }
  ```

---

### 2.2. Review Selection & Master "Select All"

#### Component Integration (`App/reconspace/assets/care-flow.js`)
- Master Checkbox in `.flow-items-head`:
  ```html
  <div class="flow-select-bar">
    <label class="flow-checkbox-label">
      <input type="checkbox" id="flowSelectAll">
      <span>Select All (<span id="flowEligibleCount">0</span>)</span>
    </label>
    <button type="button" class="flow-clear-btn secondary hidden" id="flowClearSelection">Deselect All</button>
  </div>
  ```
- Scope-Aware Selection Logic:
  - Eligible items filter:
    `row => selectable(row) && row.category !== 'protected' && row.item.disposition === 'probably_safe_cleanup'` (or non-protected).
  - Toggling `#flowSelectAll`:
    - Checked: Add all eligible items in the active category to `selected` Map.
    - Unchecked: Remove all items in the active category from `selected` Map.
  - Automatic tri-state indicator (`indeterminate`):
    - If `0 < selectedInCategory < eligibleInCategory`: `checkbox.indeterminate = true`.
    - If `selectedInCategory === eligibleInCategory && eligibleInCategory > 0`: `checkbox.checked = true; checkbox.indeterminate = false;`.
    - If `selectedInCategory === 0`: `checkbox.checked = false; checkbox.indeterminate = false;`.

---

### 2.3. Safe In-App Cleanup & Win32 Recycle Bin Execution

#### Safety Model & Non-Negotiable Invariants
1. **Reversible Only**: Uses `SHFileOperationW` with `FOF_ALLOWUNDO`. Files route to the Windows Recycle Bin, retaining full restore capabilities.
2. **System Protected Barriers**: Checked in both frontend and backend using `is_system_protected_path()`:
   - System root (`C:\Windows`, `System32`, `SysWOW64`, `WinSxS`).
   - Program Files & ProgramData system dirs.
   - User profile roots (`C:\Users\username`, Documents, Desktop, Pictures).
   - Network UNC paths & mapped drives where Recycle Bin is unsupported.
   - Symbolic links, directory junctions, and reparse points (to prevent deleting junction targets).
3. **Double Pre-flight Confirmation**:
   - Primary button in footer: `Clean Selected (N items - X GB)`.
   - Opens `#flowDialog` displaying:
     - Exact count and space freed.
     - Breakdown by classification (`Safe Temporary Caches`, `Manual Review`).
     - Preview list of exact paths to be recycled.
     - Confirmation note: *"Files are moved to Windows Recycle Bin. You can restore them anytime."*
     - Action button: `Move to Recycle Bin` + `Cancel`.

#### Backend Endpoint (`POST /api/execute-cleanup`) in `webapp.py`
```python
if parsed.path == "/api/execute-cleanup":
    try:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        approved_paths = body.get("paths", [])
        confirm = bool(body.get("confirm", False))
        
        if not confirm:
            self._send_json({"ok": False, "error": "Explicit confirmation required"}, 400)
            return

        recycled = []
        rejected = []
        freed_bytes = 0

        for path in approved_paths:
            if is_system_protected_path(path):
                rejected.append({"path": path, "reason": "Protected system directory"})
                continue
            
            # Reversible deletion via runner.py
            ok, msg = safe_recycle_path(path)
            if ok:
                recycled.append(path)
                freed_bytes += get_path_size(path)
            else:
                rejected.append({"path": path, "reason": msg})

        self._send_json({
            "ok": True,
            "recycled_count": len(recycled),
            "rejected_count": len(rejected),
            "freed_bytes": freed_bytes,
            "rejected_items": rejected
        })
    except Exception as exc:
        self._send_json({"ok": False, "error": str(exc)}, 500)
```

---

## 3. Product Roadmap (Subsequent Phases)

### Phase 2: Application Caches & Interactive Disk Tree
1. **Application Cache Collectors**:
   - Chrome, Edge, Brave, Firefox caches (`Cache`, `Code Cache`, `GPUCache`).
   - Developer tooling: `npm cache clean`, `pip cache purge`, VS Code workspaceStorage.
   - Discord & Spotify electron cache roots.
   - DirectX & NVIDIA shader caches.
2. **Interactive Visual Disk Tree**:
   - Modern hierarchical bar tree with breadcrumb traversal replacing static SVG circles.
   - Visual percentage allocation bars with drill-down and "Reveal in Explorer" / "Clean" shortcuts.

### Phase 3: ReviOS / WinUtil Windows Debloat & Tweaks
1. **System Debloat Hub**:
   - Toggle cards with real-time status and instant rollback:
     - Disable Bing Search in Windows Start Menu.
     - Disable Diagnostics & Telemetry (`DiagTrack`, CEIP).
     - Disable Lockscreen Consumer Ads & App Recommendations.
     - Disable Edge Background Preloading.
2. **Safety & Backup**:
   - Automatic `.reg` backup before applying any tweak.
   - One-click restore to stock Windows defaults.

---

## 4. Verification & Testing Criteria

1. **UI Frame Test**:
   - Test at 1920x1080 (100%, 125%, 150% scaling) and 1366x768.
   - Verify zero vertical page scroll on `home`, `cleanup`, `protection`, `performance`, `applications`, `clutter`, `reports`.
   - Verify inner scrolling works properly in `.flow-item-list` and `.tablewrap`.
2. **Select All Test**:
   - Verify master checkbox checks all non-protected items.
   - Verify unchecking clears selection.
   - Verify individual item toggle updates master checkbox to indeterminate state.
3. **Safe Cleanup Test**:
   - Select 2-3 safe temp files.
   - Trigger cleanup modal and confirm.
   - Verify files are in Windows Recycle Bin and can be restored.
   - Attempt to recycle a protected path (e.g. `C:\Windows\System32\notepad.exe`) -> verify backend rejects immediately.
