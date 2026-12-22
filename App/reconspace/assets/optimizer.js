/**
 * ReconSpace System Optimizer & Action Center UI Engine
 */
(function(window) {
  'use strict';

  let currentPlan = null;
  let activeCategory = 'all';
  let searchQuery = '';
  let selectedIds = new Set();

  function getToken() {
    // The page removes the token from the address bar, so read the shared constant instead.
    return token;
  }

  function apiFetch(url, options = {}) {
    const headers = Object.assign({}, options.headers || {}, {
      'X-ReconSpace-Token': getToken(),
      'Accept': 'application/json'
    });
    return fetch(url, Object.assign({}, options, { headers }));
  }

  function esc(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function init() {
    bindEvents();
    loadPlan();
    loadTasks();
  }

  // One-off fixes. They change no settings, so there is nothing to undo.
  async function loadTasks() {
    const box = document.getElementById('optimizerTasks');
    if (!box) return;
    let tasks;
    try { tasks = (await rsApi('/api/maintenance/status')).status.tasks; } catch (error) { return; }
    box.innerHTML = tasks.map(t => `<button type="button" class="secondary" data-task="${esc(t.id)}" title="${esc(t.description)}">${esc(t.name)}</button>`).join('');
    box.querySelectorAll('[data-task]').forEach(button => button.onclick = async () => {
      if (button.dataset.task === 'restart_explorer' && !window.confirm('Restart Explorer? The taskbar disappears for a few seconds and open folder windows close.')) return;
      button.disabled = true;
      try { rsMessage(button.textContent, (await rsApi('/api/maintenance/run', { task: button.dataset.task })).message); }
      catch (error) { rsMessage(button.textContent, error.message); }
      button.disabled = false;
    });
  }

  function bindEvents() {
    const searchInput = document.getElementById('optimizerSearchInput');
    if (searchInput) {
      searchInput.addEventListener('input', e => {
        searchQuery = e.target.value.toLowerCase().trim();
        renderTable();
      });
    }

    const selectAllCheck = document.getElementById('optimizerSelectAllCheck');
    if (selectAllCheck) {
      selectAllCheck.addEventListener('change', e => {
        const checked = e.target.checked;
        const visibleItems = getFilteredItems().filter(selectable);
        visibleItems.forEach(it => {
          if (checked) selectedIds.add(it.id);
          else selectedIds.delete(it.id);
        });
        updateCheckboxes();
        updateSelectedCounter();
      });
    }

    const simBtn = document.getElementById('optimizerSimulateBtn');
    if (simBtn) {
      simBtn.addEventListener('click', runSimulation);
    }

    const applyBtn = document.getElementById('optimizerApplyBtn');
    if (applyBtn) {
      applyBtn.addEventListener('click', runApply);
    }

    const rollbackBtn = document.getElementById('optimizerRollbackBtn');
    if (rollbackBtn) {
      rollbackBtn.addEventListener('click', showRollbackDrawer);
    }

    const exportBtn = document.getElementById('optimizerExportBtn');
    if (exportBtn) {
      exportBtn.addEventListener('click', exportIntune);
    }

    // Category pills
    const pills = document.querySelectorAll('.optimizer-pill[data-category]');
    pills.forEach(p => {
      p.addEventListener('click', () => {
        pills.forEach(x => x.classList.remove('active'));
        p.classList.add('active');
        activeCategory = p.dataset.category || 'all';
        renderTable();
      });
    });
  }

  // The engine uses finer categories than the filter buttons.
  function groupOf(item) {
    if (item.category === 'service_tuning') return 'services';
    if (item.category.startsWith('debloat_')) return 'debloat_registry';
    return item.category === 'disk_cleanup' ? 'disk_cleanup' : 'system_tuning';
  }

  const selectable = item => !item.already_applied && !item.blocked_reason && (currentPlan.is_admin || !item.requires_elevation);

  function loadPlan() {
    return apiFetch('/api/actions/plan')
      .then(res => res.json().then(data => {
        if (!res.ok || !data.items) throw new Error(data.error || `Request failed (${res.status})`);
        return data;
      }))
      .then(data => {
        currentPlan = data;
        // Start with the safe, quick set. Everything else is a choice.
        selectedIds.clear();
        data.items.filter(it => it.recommended && selectable(it)).forEach(it => selectedIds.add(it.id));
        renderHero();
        renderTable();
        updateCategoryCounts();
      })
      .catch(err => {
        const list = document.getElementById('optimizerList');
        if (list) list.innerHTML = `<div class="error" style="padding:24px;text-align:center">Could not load optimizations: ${esc(err.message)}</div>`;
      });
  }

  function renderHero() {
    if (!currentPlan) return;
    const prof = currentPlan.hardware_profile || {};
    const ramGb = prof.ram_gb ?? 'Unknown';
    const formFactor = prof.is_laptop ? 'Laptop / Mobile' : 'Desktop / Workstation';
    const driveType = prof.is_ssd ? 'Solid State Drive (SSD/NVMe)' : 'Hard Disk Drive (HDD)';
    const pending = currentPlan.items.filter(it => !it.already_applied && !it.blocked_reason).length;

    const ramEl = document.getElementById('optHwRam');
    if (ramEl) ramEl.textContent = `${ramGb} GB RAM`;

    const ramSubEl = document.getElementById('optHwRamSub');
    if (ramSubEl) ramSubEl.textContent = `${pending} of ${currentPlan.items.length} optimizations not applied yet`;

    const ffEl = document.getElementById('optHwFormFactor');
    if (ffEl) ffEl.textContent = formFactor;

    const ffSubEl = document.getElementById('optHwFormFactorSub');
    if (ffSubEl) ffSubEl.textContent = prof.is_laptop ? 'Hibernation is left on' : 'Hibernation can be turned off';

    const driveEl = document.getElementById('optHwDrive');
    if (driveEl) driveEl.textContent = driveType;

    const safetyEl = document.getElementById('optHwSafety');
    if (safetyEl) {
      safetyEl.innerHTML = currentPlan.is_admin ? 'Administrator' : 'Standard user <button type="button" class="link-button" onclick="restartAsAdmin()">Restart as admin</button>';
    }
  }

  function getFilteredItems() {
    if (!currentPlan || !currentPlan.items) return [];
    return currentPlan.items.filter(it => {
      if (activeCategory !== 'all' && groupOf(it) !== activeCategory) return false;
      if (searchQuery) {
        const text = `${it.title} ${it.description} ${it.target}`.toLowerCase();
        if (!text.includes(searchQuery)) return false;
      }
      return true;
    });
  }

  function updateCategoryCounts() {
    if (!currentPlan || !currentPlan.items) return;
    const items = currentPlan.items;
    const counts = {
      all: items.length,
      system_tuning: items.filter(i => groupOf(i) === 'system_tuning').length,
      services: items.filter(i => groupOf(i) === 'services').length,
      debloat_registry: items.filter(i => groupOf(i) === 'debloat_registry').length,
      disk_cleanup: items.filter(i => groupOf(i) === 'disk_cleanup').length,
    };
    Object.keys(counts).forEach(k => {
      const el = document.getElementById(`optCount_${k}`);
      if (el) el.textContent = `(${counts[k]})`;
    });
  }

  function renderTable() {
    const tbody = document.getElementById('optimizerList');
    if (!tbody) return;

    // Things still to do come first, finished ones last.
    const items = getFilteredItems().sort((a, b) => (selectable(b) - selectable(a)) || (a.already_applied - b.already_applied));
    if (!items.length) {
      tbody.innerHTML = `<div style="padding:32px;text-align:center;color:var(--text-dim)">No optimization actions match your filter.</div>`;
      return;
    }

    tbody.innerHTML = items.map(it => {
      const checked = selectedIds.has(it.id) ? 'checked' : '';
      const isReversible = it.action_type !== 'DISM_CLEANUP' && it.action_type !== 'RECYCLE_PATH';
      const badgeCls = isReversible ? 'reversible' : 'cleanup';
      const badgeLabel = isReversible ? 'Can be undone' : it.action_type === 'DISM_CLEANUP' ? 'Permanent' : 'Recycle Bin';
      const state = it.already_applied ? (it.current === 'Not installed' || it.current === 'Nothing to clean' ? it.current : 'Already set')
        : it.blocked_reason ? 'Not advised here'
        : !currentPlan.is_admin && it.requires_elevation ? 'Needs administrator'
        : it.current ? `Now: ${it.current}` : '';

      return `
        <div class="optimizer-row" data-id="${esc(it.id)}">
          <div>
            <input type="checkbox" class="optimizer-checkbox item-check" aria-label="${esc(it.title)}" data-id="${esc(it.id)}" ${checked} ${selectable(it) ? '' : 'disabled'}>
          </div>
          <div class="optimizer-title-cell">
            <span class="item-title" title="${esc(it.title)}">${esc(it.title)}</span>
            <span class="item-desc" title="${esc(it.description)} ${esc(it.estimated_benefit)}">${esc(it.blocked_reason || it.description)}</span>
          </div>
          <div class="optimizer-target-cell" title="${esc(it.target)}">${esc(it.target)}</div>
          <div class="optimizer-benefit-cell" title="${esc(it.blocked_reason || it.estimated_benefit)}">${esc(state)}</div>
          <div>
            <span class="optimizer-reversible-badge ${badgeCls}">${badgeLabel}</span>
          </div>
        </div>
      `;
    }).join('');

    // Bind individual checkboxes
    tbody.querySelectorAll('.item-check').forEach(chk => {
      chk.addEventListener('change', e => {
        const id = e.target.dataset.id;
        if (e.target.checked) selectedIds.add(id);
        else selectedIds.delete(id);
        updateSelectedCounter();
      });
    });

    updateSelectedCounter();
  }

  function updateCheckboxes() {
    document.querySelectorAll('.item-check').forEach(chk => {
      chk.checked = selectedIds.has(chk.dataset.id);
    });
  }

  function updateSelectedCounter() {
    const el = document.getElementById('optSelectedCounter');
    if (el) {
      el.textContent = `${selectedIds.size} of ${currentPlan ? currentPlan.items.length : 0} selected`;
    }
    const selectAll = document.getElementById('optimizerSelectAllCheck');
    if (selectAll && currentPlan) {
      const open = getFilteredItems().filter(selectable);
      const picked = open.filter(it => selectedIds.has(it.id)).length;
      selectAll.checked = open.length > 0 && picked === open.length;
      selectAll.indeterminate = picked > 0 && picked < open.length;
      selectAll.disabled = !open.length;
    }
    const applyBtn = document.getElementById('optimizerApplyBtn');
    if (applyBtn) {
      applyBtn.disabled = selectedIds.size === 0;
    }
  }

  function runSimulation() {
    if (!currentPlan) return;
    openDrawer('Simulation Preview (Dry-Run)');
    const content = document.getElementById('optimizerDrawerContent');
    content.innerHTML = `<div style="color:var(--text-dim);padding:10px;">Simulating changes across ${selectedIds.size} approved items...</div>`;

    apiFetch('/api/actions/apply', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        plan: currentPlan,
        dry_run: true,
        confirm: false,
        approved_ids: Array.from(selectedIds),
        create_restore_point: false
      })
    })
    .then(res => res.json())
    .then(res => {
      renderExecutionResults(res, true);
    })
    .catch(err => {
      content.innerHTML = `<div class="error" style="padding:16px;">Simulation failed: ${esc(err.message)}</div>`;
    });
  }

  function runApply() {
    if (!currentPlan || selectedIds.size === 0) return;
    const count = selectedIds.size;
    const confirmed = window.confirm(
      `Apply ${count} selected optimizations?\n\n` +
      `• Windows makes a restore point first, or ReconSpace backs up the affected registry keys.\n` +
      `• Setting and service changes can be undone from Rollback History.\n` +
      `• Cleaned files go to the Recycle Bin. Windows update cleanup is permanent.`
    );
    if (!confirmed) return;

    openDrawer('Applying Optimizations');
    const content = document.getElementById('optimizerDrawerContent');
    content.innerHTML = `
      <div style="padding:15px;color:var(--primary);">
        <p>Saving a restore point, then applying your choices…</p>
        <p style="font-size:11px;color:var(--text-dim);">This can take a few minutes. Windows update cleanup can take up to 30.</p>
      </div>
    `;

    apiFetch('/api/actions/apply', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        plan: currentPlan,
        dry_run: false,
        confirm: true,
        approved_ids: Array.from(selectedIds),
        create_restore_point: true
      })
    })
    .then(res => res.json())
    .then(res => {
      renderExecutionResults(res, false);
      // Reload plan to reflect newly configured states
      loadPlan();
    })
    .catch(err => {
      content.innerHTML = `<div class="error" style="padding:16px;">Execution failed: ${esc(err.message)}</div>`;
    });
  }

  function renderExecutionResults(res, isDryRun) {
    const content = document.getElementById('optimizerDrawerContent');
    if (!res.success) {
      content.innerHTML = `
        <div class="error" style="padding:16px;border-radius:10px;">
          <h4>Execution Stopped</h4>
          <p>${esc(res.error || 'Unknown error occurred.')}</p>
        </div>
      `;
      return;
    }

    const actions = res.actions || [];
    const successCount = actions.filter(a => a.status === 'SUCCESS').length;
    const skippedCount = actions.filter(a => a.status.startsWith('SKIPPED')).length;
    const failedCount = actions.filter(a => a.status === 'FAILED' || a.status === 'REJECTED_SAFETY_POLICY').length;

    let html = `
      <div style="display:flex;gap:12px;margin-bottom:14px;">
        <div class="optimizer-hw-card" style="flex:1;">
          <span class="hw-title">${isDryRun ? 'Simulated' : 'Applied'}</span>
          <span class="hw-val" style="color:var(--good);">${successCount}</span>
        </div>
        <div class="optimizer-hw-card" style="flex:1;">
          <span class="hw-title">Skipped</span>
          <span class="hw-val" style="color:var(--text-dim);">${skippedCount}</span>
        </div>
        <div class="optimizer-hw-card" style="flex:1;">
          <span class="hw-title">Failed</span>
          <span class="hw-val" style="color:var(--risk);">${failedCount}</span>
        </div>
      </div>
    `;

    if (res.ledger_path && !isDryRun) {
      html += `
        <div class="notice" style="margin-bottom:14px;">
          <b>Undo is available</b> in Rollback History.<br>
          <small>${res.restore_point_created ? 'Windows also created a restore point.' : res.registry_backup_created ? 'The affected registry keys were also backed up.' : ''} Some changes take effect after you sign out or restart.</small>
        </div>
      `;
    }

    html += `<div class="optimizer-execution-log">`;
    actions.forEach(a => {
      const cls = a.status === 'SUCCESS' ? 'log-success' : (a.status === 'FAILED' ? 'log-fail' : 'log-skip');
      html += `<div><span class="${cls}">[${esc(a.status)}]</span> <b>${esc(a.item_id)}</b>: ${esc(a.target)} - ${esc(a.message)}</div>`;
    });
    html += `</div>`;

    content.innerHTML = html;
  }

  function showRollbackDrawer() {
    openDrawer('Rollback Session History');
    const content = document.getElementById('optimizerDrawerContent');
    content.innerHTML = `<div style="padding:15px;color:var(--text-dim);">Loading saved rollback ledgers...</div>`;

    apiFetch('/api/actions/ledgers')
      .then(res => res.json())
      .then(data => {
        const ledgers = data.ledgers || [];
        if (!ledgers.length) {
          content.innerHTML = `
            <div style="padding:24px;text-align:center;color:var(--text-dim);">
              <p>No previous optimization sessions found.</p>
              <small>Ledgers are created automatically whenever optimizations are applied.</small>
            </div>
          `;
          return;
        }

        let html = `<p style="font-size:12px;color:var(--text-muted);margin-bottom:12px;">Select a previous optimization session to revert all its changes:</p>`;
        ledgers.forEach(led => {
          const dt = new Date(led.created_at * 1000).toLocaleString();
          html += `
            <div class="optimizer-ledger-card" style="margin-bottom:12px;">
              <div class="ledger-time">${dt}</div>
              <div class="ledger-id">${esc(led.ledger_id)}</div>
              <div class="ledger-stats">
                <span>${led.total_actions} actions recorded</span> •
                <span style="color:var(--good);">${led.total_reversibles} reversible steps</span>
              </div>
              <button class="secondary" style="margin-top:6px;align-self:flex-start;font-size:11px;min-height:30px;" onclick="window.OptimizerUI.revertLedger('${esc(led.ledger_id)}')">
                Undo / Rollback This Session
              </button>
            </div>
          `;
        });
        content.innerHTML = html;
      })
      .catch(err => {
        content.innerHTML = `<div class="error" style="padding:16px;">Failed to load ledgers: ${esc(err.message)}</div>`;
      });
  }

  function revertLedger(ledgerId) {
    const confirmed = window.confirm(`Roll back session "${ledgerId}"?\n\nThis will restore all registry keys and services to their previous states.`);
    if (!confirmed) return;

    const content = document.getElementById('optimizerDrawerContent');
    content.innerHTML = `<div style="padding:15px;color:var(--warn);">Executing rollback... Please wait.</div>`;

    apiFetch('/api/actions/rollback', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ledger_id: ledgerId })
    })
    .then(res => res.json())
    .then(res => {
      if (res.success) {
        content.innerHTML = `
          <div class="notice" style="border-color:var(--good);margin-bottom:12px;">
            <h4 style="color:var(--good);">Rollback Complete</h4>
            <p>Successfully reversed ${res.total_rolled_back} actions from session ${esc(ledgerId)}.</p>
          </div>
          <button class="primary" onclick="window.OptimizerUI.loadPlan(); window.OptimizerUI.closeDrawer();">Refresh Optimizer</button>
        `;
      } else {
        content.innerHTML = `<div class="error" style="padding:16px;">Rollback failed: ${esc(res.error || 'Unknown error')}</div>`;
      }
    })
    .catch(err => {
      content.innerHTML = `<div class="error" style="padding:16px;">Rollback error: ${esc(err.message)}</div>`;
    });
  }

  function exportIntune() {
    apiFetch('/api/actions/export-intune')
      .then(res => { if (!res.ok) throw new Error(`Request failed (${res.status})`); return res.blob(); })
      .then(blob => {
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.download = 'ReconSpace-Intune-Remediation.zip';
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 10000);
      })
      .catch(err => alert('Export failed: ' + err.message));
  }

  function openDrawer(title) {
    const backdrop = document.getElementById('optimizerDrawerBackdrop');
    const drawer = document.getElementById('optimizerDrawer');
    const titleEl = document.getElementById('optimizerDrawerTitle');
    if (titleEl) titleEl.textContent = title || 'Action Details';
    if (backdrop) backdrop.classList.add('open');
    if (drawer) drawer.classList.add('open');
  }

  function closeDrawer() {
    const backdrop = document.getElementById('optimizerDrawerBackdrop');
    const drawer = document.getElementById('optimizerDrawer');
    if (backdrop) backdrop.classList.remove('open');
    if (drawer) drawer.classList.remove('open');
  }

  window.OptimizerUI = {
    init: init,
    loadPlan: loadPlan,
    revertLedger: revertLedger,
    closeDrawer: closeDrawer,
  };

})(window);
