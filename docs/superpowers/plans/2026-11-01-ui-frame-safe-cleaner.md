# UI Frame Lock, Bulk Review & Safe Cleaner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Transform ReconSpace into a zero-page-scroll 100vh desktop application shell, add a scope-aware master "Select All" checkbox in the review flow, and implement in-app safe cleanup with itemized pre-flight confirmation via Windows Recycle Bin (`SHFileOperationW`).

**Architecture:** Lock the outer viewport (`html`, `body`, `.wrap`, `.workspace`) to `height: 100vh; overflow: hidden;`. Connect the CareFlow frontend to a new backend `/api/execute-cleanup` endpoint guarded by `runner.py`'s `safe_recycle_path()` and `is_system_protected_path()`.

**Tech Stack:** Python 3.11+, Vanilla JavaScript (ES2022), CSS3 (Flexbox/Grid), Win32 Shell API (`ctypes.windll.shell32.SHFileOperationW`).

## Global Constraints
- Reversible file operations only: deletions must delegate to Windows Recycle Bin with `FOF_ALLOWUNDO`. Never raw `os.remove` or `shutil.rmtree` on unconfirmed disks.
- System directory protection: `is_system_protected_path()` must reject any path inside `System32`, `Windows`, `Program Files`, user profile roots, or reparse points.
- Zero horizontal or vertical page scrollbars across all pages in standard desktop viewport (>= 1280x720).

---

### Task 1: Viewport & 100vh App-Shell Layout

**Files:**
- Modify: `App/reconspace/assets/care.css`
- Modify: `App/reconspace/assets/experience.css`
- Modify: `App/reconspace/assets/care-flow.css`
- Test: Manual visual check on `127.0.0.1:8000` across Home, Cleanup, and Reports.

**Interfaces:**
- Consumes: Existing DOM containers (`.wrap`, `.hero`, `.workspace`, `#scanComposer`, `.flow-manager`).
- Produces: Strict 100vh layout with `overflow: hidden` on page root, internal scrolling on lists.

- [ ] **Step 1: Update root container CSS in `care.css`**
Lock `html`, `body`, `.wrap`, `.hero`, and `.workspace` to exact 100vh without page scroll:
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
  padding: 16px 28px;
  box-sizing: border-box;
}
```

- [ ] **Step 2: Constrain Smart Audit home screen sizing in `care.css` and `experience.css`**
Adjust `.smart-stage`, `.desktop-art`, `.welcome-actions`, and `.care-strip` so the complete Home view fits within 100vh without scrolling on 720p/1080p:
```css
.smart-stage {
  min-height: 0;
  max-height: 46vh;
  padding: 8px 10px 0;
  gap: 8px;
}
.desktop-art {
  max-height: 36vh;
  width: auto;
  object-fit: contain;
}
.welcome-actions {
  padding: 6px 0 16px;
  gap: 8px;
}
.care-strip {
  padding: 8px 0 0;
  max-width: 980px;
  margin: auto;
}
```

- [ ] **Step 3: Update `.flow-manager` flex heights in `care-flow.css`**
Ensure review flow spans full remaining vertical space without expanding page body:
```css
.flow-manager {
  height: calc(100vh - 110px);
  max-height: calc(100vh - 110px);
  display: grid;
  grid-template-columns: 180px minmax(300px, 1fr) 280px;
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

- [ ] **Step 4: Verify in browser**
Run: `python -m reconspace.webapp --no-open --port 8912`
Verify: Open `http://127.0.0.1:8912/`, inspect computed CSS, verify body scrollbar is 0px and overflow is hidden.

- [ ] **Step 5: Commit**
```bash
git add App/reconspace/assets/care.css App/reconspace/assets/experience.css App/reconspace/assets/care-flow.css
git commit -m "fix(ui): establish rigid 100vh app-shell and eliminate page scrollbars"
```

---

### Task 2: Backend Safe Cleanup API (`POST /api/execute-cleanup`)

**Files:**
- Modify: `App/reconspace/webapp.py:3375-3450`
- Create: `App/tests/test_safe_cleaner_api.py`

**Interfaces:**
- Consumes: JSON payload `{"paths": [...], "confirm": true}` and session token.
- Produces: JSON response `{"ok": true, "recycled_count": int, "freed_bytes": int, "rejected_items": [...]}`.

- [ ] **Step 1: Write failing test in `App/tests/test_safe_cleaner_api.py`**
```python
import json
import tempfile
import os
from pathlib import Path
import pytest
from reconspace.runner import is_system_protected_path, safe_recycle_path

def test_system_protected_path_rejects_critical_dirs():
    assert is_system_protected_path("C:\\Windows") is True
    assert is_system_protected_path("C:\\Windows\\System32") is True
    assert is_system_protected_path("C:\\Program Files") is True
    assert is_system_protected_path("C:\\") is True

def test_safe_recycle_path_on_temp_file():
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(b"disposable cache test")
        temp_path = tf.name

    assert os.path.exists(temp_path)
    ok, msg = safe_recycle_path(temp_path)
    assert ok is True
    assert not os.path.exists(temp_path)
```

- [ ] **Step 2: Run test to verify it fails/passes**
Run: `pytest App/tests/test_safe_cleaner_api.py -v`
Expected: PASS for unit safety tests.

- [ ] **Step 3: Implement `/api/execute-cleanup` in `App/reconspace/webapp.py`**
In `webapp.py` inside `Handler.do_POST`:
```python
        if parsed.path == "/api/execute-cleanup":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 10 * 1024 * 1024:
                    self._send_text("Invalid request body size", 400)
                    return
                body = json.loads(self.rfile.read(length) or b"{}", parse_constant=_reject_json_constant)
                if not isinstance(body, dict):
                    self._send_text("Request body must be a JSON object", 400)
                    return

                paths = body.get("paths") or []
                confirm = bool(body.get("confirm", False))
                if not confirm:
                    self._send_json({"ok": False, "error": "Explicit user confirmation required"}, 400)
                    return

                from .runner import is_system_protected_path, safe_recycle_path

                recycled = []
                rejected = []
                freed_bytes = 0

                for p in paths:
                    if not isinstance(p, str) or not p.strip():
                        continue
                    clean_path = os.path.abspath(p.strip())
                    if not os.path.exists(clean_path):
                        rejected.append({"path": p, "reason": "Path does not exist"})
                        continue
                    if is_system_protected_path(clean_path):
                        rejected.append({"path": p, "reason": "Path is protected by system safety invariants"})
                        continue

                    # Calculate size before recycling
                    size = 0
                    try:
                        if os.path.isfile(clean_path):
                            size = os.path.getsize(clean_path)
                        elif os.path.isdir(clean_path):
                            for root, _, files in os.walk(clean_path):
                                for f in files:
                                    try:
                                        size += os.path.getsize(os.path.join(root, f))
                                    except OSError:
                                        pass
                    except OSError:
                        size = 0

                    ok, msg = safe_recycle_path(clean_path)
                    if ok:
                        recycled.append(clean_path)
                        freed_bytes += size
                    else:
                        rejected.append({"path": clean_path, "reason": msg})

                self._send_json({
                    "ok": True,
                    "recycled_count": len(recycled),
                    "rejected_count": len(rejected),
                    "freed_bytes": freed_bytes,
                    "recycled_paths": recycled,
                    "rejected_items": rejected
                })
                return
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, 500)
                return
```

- [ ] **Step 4: Add HTTP test verifying `/api/execute-cleanup` rejection of protected paths**
In `App/tests/test_safe_cleaner_api.py`, add API test verifying 400 when unconfirmed and rejection of protected paths.
Run: `pytest App/tests/test_safe_cleaner_api.py -v`
Expected: PASS

- [ ] **Step 5: Commit**
```bash
git add App/reconspace/webapp.py App/tests/test_safe_cleaner_api.py
git commit -m "feat(api): add /api/execute-cleanup endpoint with Recycle Bin reversibility"
```

---

### Task 3: Scope-Aware "Select All" & Bulk Actions

**Files:**
- Modify: `App/reconspace/assets/care-flow.js`
- Modify: `App/reconspace/assets/care-flow.css`

**Interfaces:**
- Consumes: Filtered rows in `care-flow.js`.
- Produces: Master checkbox with tri-state indeterminate handling, bulk select/deselect in `selected` Map.

- [ ] **Step 1: Add Select All markup to `renderReview` in `care-flow.js`**
Update `.flow-items-head` in `care-flow.js`:
```javascript
const eligible = filtered().filter(selectable);
const selectedEligible = eligible.filter(r => selected.has(r.key));
const allSelected = eligible.length > 0 && selectedEligible.length === eligible.length;
const someSelected = selectedEligible.length > 0 && !allSelected;
```
Add master checkbox HTML:
```html
<div class="flow-select-bar">
  <label class="flow-select-all-label">
    <input type="checkbox" id="flowSelectAll" ${allSelected ? 'checked' : ''} aria-label="Select all eligible items">
    <span>Select All (${eligible.length})</span>
  </label>
  ${selected.size > 0 ? `<button type="button" class="flow-clear-btn secondary" onclick="CareFlow.clearSelection()">Deselect All (${selected.size})</button>` : ''}
</div>
```

- [ ] **Step 2: Bind tri-state logic and toggle events in `care-flow.js`**
```javascript
const selectAllBox = document.querySelector('#flowSelectAll');
if (selectAllBox) {
  selectAllBox.indeterminate = someSelected;
  selectAllBox.onchange = () => {
    if (selectAllBox.checked) {
      eligible.forEach(r => selected.set(r.key, r));
    } else {
      eligible.forEach(r => selected.delete(r.key));
    }
    renderReview();
  };
}
```
Expose `clearSelection()`:
```javascript
function clearSelection() {
  selected.clear();
  renderReview();
}
```

- [ ] **Step 3: Update `care-flow.css` styling for selection bar**
```css
.flow-select-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8px 14px;
  background: rgba(205, 237, 242, 0.04);
  border-bottom: 1px solid var(--border);
}
.flow-select-all-label {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 11px;
  font-weight: 550;
  cursor: pointer;
  color: #e5f0f2;
}
.flow-clear-btn {
  font-size: 10px;
  padding: 3px 8px;
  min-height: 24px;
}
```

- [ ] **Step 4: Verify in browser**
Test clicking "Select All": all eligible items are selected. Test clicking a single item: master checkbox becomes indeterminate. Test "Deselect All": all items clear.

- [ ] **Step 5: Commit**
```bash
git add App/reconspace/assets/care-flow.js App/reconspace/assets/care-flow.css
git commit -m "feat(flow): add scope-aware Select All and bulk selection controls"
```

---

### Task 4: Itemized Pre-flight Confirmation & In-App Cleanup Execution

**Files:**
- Modify: `App/reconspace/assets/care-flow.js`
- Modify: `App/reconspace/assets/care-flow.css`

**Interfaces:**
- Consumes: `selected` items Map in `care-flow.js`.
- Produces: Confirmation modal `#flowDialog`, API call to `/api/execute-cleanup`, UI removal of recycled findings.

- [ ] **Step 1: Add "Clean Selected Items" primary button to footer in `care-flow.js`**
Update `.flow-review-footer`:
```javascript
<footer class="flow-review-footer">
  <div>
    <b>${selected.size} items in review plan (${bytes(totalBytes)})</b>
    <small>Estimates may overlap. Items recycle to Windows Recycle Bin.</small>
  </div>
  <div style="display:flex;gap:10px">
    <button class="secondary" onclick="CareFlow.confirmPlan()" ${selected.size ? '' : 'disabled'}>Download Plan</button>
    <button class="primary flow-clean-btn" onclick="CareFlow.confirmCleanup()" ${selected.size ? '' : 'disabled'}>
      🧹 Clean Selected Items
    </button>
  </div>
</footer>
```

- [ ] **Step 2: Implement `confirmCleanup()` and `executeCleanup()` in `care-flow.js`**
```javascript
function confirmCleanup() {
  if (!selected.size) return;
  const items = [...selected.values()];
  const totalBytes = items.reduce((sum, r) => sum + estimate(r), 0);
  const paths = items.map(r => path(r)).filter(Boolean);

  dialog(`
    <span class="smart-eyebrow">Safe In-App Cleanup</span>
    <h2>Clean ${items.length} Selected Items?</h2>
    <p>Estimated space to reclaim: <b>${bytes(totalBytes)}</b></p>
    <div class="flow-clean-alert">
      <b>Safety Notice:</b> Files will be moved to the <b>Windows Recycle Bin</b> (never permanently deleted). You can restore them at any time. Protected system files are automatically blocked.
    </div>
    <div class="flow-clean-preview">
      ${items.slice(0, 15).map(r => `<div class="flow-clean-path"><span>📄 ${esc(title(r))}</span><code>${esc(path(r))}</code></div>`).join('')}
      ${items.length > 15 ? `<small style="color:var(--text-dim)">...and ${items.length - 15} more items</small>` : ''}
    </div>
    <div class="flow-dialog-actions">
      <button class="secondary" onclick="document.querySelector('#flowDialog').close()">Cancel</button>
      <button class="dangerish" id="btnExecuteCleanup" onclick="CareFlow.executeCleanup()">Move ${items.length} Items to Recycle Bin</button>
    </div>
  `);
}

async function executeCleanup() {
  const btn = document.querySelector('#btnExecuteCleanup');
  if (btn) { btn.disabled = true; btn.textContent = 'Recycling files...'; }
  const items = [...selected.values()];
  const paths = items.map(r => path(r)).filter(Boolean);

  try {
    const res = await fetch('/api/execute-cleanup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-RS-Token': SESSION_TOKEN },
      body: JSON.stringify({ paths, confirm: true })
    });
    const data = await res.json();
    if (!data.ok) throw new Error(data.error || 'Cleanup failed');

    // Update state & remove recycled items from REPORT findings
    const recycledSet = new Set(data.recycled_paths || []);
    if (Array.isArray(REPORT?.findings)) {
      REPORT.findings = REPORT.findings.filter(f => !recycledSet.has(f.path));
    }
    selected.clear();
    document.querySelector('#flowDialog').close();

    // Show completion receipt
    navigation('receipt');
    document.querySelector('#flowContent').innerHTML = `
      <section class="flow-receipt">
        <span class="flow-receipt-mark">✓</span>
        <span class="smart-eyebrow">Cleanup Complete</span>
        <h2>Successfully Recycled ${data.recycled_count} Items</h2>
        <p>Freed approximately <b>${bytes(data.freed_bytes)}</b> of disk space.</p>
        <p class="small">Files were moved to your Windows Recycle Bin. Nothing was permanently destroyed.</p>
        <div class="flow-primary">
          <button onclick="CareFlow.review('${category}')">Return to Review</button>
          <button class="secondary" onclick="navigatePage('home')">Back to Home</button>
        </div>
      </section>
    `;
  } catch (err) {
    dialog(`<h3>Cleanup Failed</h3><p>${esc(err.message)}</p><div class="flow-dialog-actions"><button onclick="document.querySelector('#flowDialog').close()">Close</button></div>`);
  }
}
```

- [ ] **Step 3: Add CSS for cleanup dialog and preview list in `care-flow.css`**
```css
.flow-clean-alert {
  padding: 12px;
  background: rgba(182, 230, 220, 0.08);
  border: 1px solid rgba(182, 230, 220, 0.2);
  border-radius: 10px;
  font-size: 11px;
  line-height: 1.6;
  margin: 12px 0;
  color: #d1f4ed;
}
.flow-clean-preview {
  max-height: 160px;
  overflow-y: auto;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 8px 12px;
  background: rgba(0, 0, 0, 0.2);
  margin-bottom: 14px;
}
.flow-clean-path {
  font-size: 10px;
  margin: 4px 0;
  display: flex;
  flex-direction: column;
}
.flow-clean-path code {
  color: var(--text-dim);
  font-family: Consolas, monospace;
}
```

- [ ] **Step 4: Verify end-to-end execution**
Run scan on a temp directory with disposable files. Select files with Select All. Click "Clean Selected Items". Confirm dialog. Check Windows Recycle Bin to verify files arrived safely and can be restored.

- [ ] **Step 5: Commit**
```bash
git add App/reconspace/assets/care-flow.js App/reconspace/assets/care-flow.css
git commit -m "feat(flow): add pre-flight confirmation modal and in-app Recycle Bin execution"
```

---

### Task 5: End-to-End Verification & Test Suite

**Files:**
- Create: `App/tests/test_care_flow_cleaner.py`
- Modify: `App/reconspace/webapp.py` (if any regression detected)

- [ ] **Step 1: Write integration tests covering full lifecycle**
```python
import pytest
from reconspace.runner import safe_recycle_path, is_system_protected_path

def test_protected_roots_never_recycled():
    protected = [
        "C:\\Windows\\System32\\cmd.exe",
        "C:\\Program Files\\Common Files",
        "C:\\ProgramData\\Microsoft",
        "C:\\Users\\Public",
    ]
    for p in protected:
        assert is_system_protected_path(p) is True
        ok, reason = safe_recycle_path(p)
        assert ok is False
        assert "protected" in reason.lower()
```

- [ ] **Step 2: Run all test suites**
Run: `pytest App/tests/ -v`
Expected: ALL PASS.

- [ ] **Step 3: Commit**
```bash
git add App/tests/
git commit -m "test: add comprehensive safe cleaner verification test suite"
```
