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
    return (window.TOKEN || (new URLSearchParams(window.location.search)).get('token') || '');
  }

  function apiFetch(url, options = {}) {
    const token = getToken();
    const headers = Object.assign({}, options.headers || {}, {
      'X-ReconSpace-Token': token,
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
        const visibleItems = getFilteredItems();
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

  function loadPlan() {
    apiFetch('/api/actions/plan')
      .then(res => res.json())
      .then(data => {
        currentPlan = data;
        // Default select all items initially
        selectedIds.clear();
        (data.items || []).forEach(it => selectedIds.add(it.id));
        renderHero();
        renderTable();
        updateCategoryCounts();
      })
      .catch(err => console.error('Failed to load action plan:', err));
  }

  function renderHero() {
    if (!currentPlan) return;
    const prof = currentPlan.hardware_profile || {};
    const ramGb = prof.total_ram_bytes ? (prof.total_ram_bytes / (1024**3)).toFixed(1) : 'Unknown';
    const formFactor = prof.is_laptop ? 'Laptop / Mobile' : 'Desktop / Workstation';
    const driveType = prof.is_ssd ? 'Solid State Drive (SSD/NVMe)' : 'Hard Disk Drive (HDD)';
    const safety = currentPlan.safety_report || {};

    const ramEl = document.getElementById('optHwRam');
    if (ramEl) ramEl.textContent = `${ramGb} GB RAM`;

    const ramSubEl = document.getElementById('optHwRamSub');
    if (ramSubEl) ramSubEl.textContent = `SvcHost split: ${(prof.total_ram_bytes ? prof.total_ram_bytes / 1024 : 0).toLocaleString()} KB`;

    const ffEl = document.getElementById('optHwFormFactor');
    if (ffEl) ffEl.textContent = formFactor;

    const ffSubEl = document.getElementById('optHwFormFactorSub');
    if (ffSubEl) ffSubEl.textContent = prof.is_laptop ? 'Battery & Power Plan Guard Active' : 'Hibernation Disabled for Space';

    const driveEl = document.getElementById('optHwDrive');
    if (driveEl) driveEl.textContent = driveType;

    const safetyEl = document.getElementById('optHwSafety');
    if (safetyEl) {
      safetyEl.textContent = safety.is_admin ? 'Elevated Administrator' : 'Standard User (Elevation Needed)';
      safetyEl.style.color = safety.is_admin ? 'var(--good)' : 'var(--warn)';
    }
  }

  function getFilteredItems() {
    if (!currentPlan || !currentPlan.items) return [];
    return currentPlan.items.filter(it => {
      if (activeCategory !== 'all' && it.category !== activeCategory) return false;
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
      system_tuning: items.filter(i => i.category === 'system_tuning').length,
      services: items.filter(i => i.category === 'services').length,
      debloat_registry: items.filter(i => i.category === 'debloat_registry').length,
      disk_cleanup: items.filter(i => i.category === 'disk_cleanup').length,
    };
    Object.keys(counts).forEach(k => {
      const el = document.getElementById(`optCount_${k}`);
      if (el) el.textContent = `(${counts[k]})`;
    });
  }

  function renderTable() {
    const tbody = document.getElementById('optimizerList');
    if (!tbody) return;

    const items = getFilteredItems();
    if (!items.length) {
      tbody.innerHTML = `<div style="padding:32px;text-align:center;color:var(--text-dim)">No optimization actions match your filter.</div>`;
      return;
    }

    tbody.innerHTML = items.map(it => {
      const checked = selectedIds.has(it.id) ? 'checked' : '';
      const isReversible = it.action_type !== 'DISM_CLEANUP' && it.action_type !== 'RECYCLE_PATH';
      const badgeCls = isReversible ? 'reversible' : 'cleanup';
      const badgeLabel = isReversible ? '✦ Reversible' : '⚠ Disk Cleanup';

      return `
        <div class="optimizer-row" data-id="${esc(it.id)}">
          <div>
            <input type="checkbox" class="optimizer-checkbox item-check" data-id="${esc(it.id)}" ${checked}>
          </div>
          <div class="optimizer-title-cell">
            <span class="item-title" title="${esc(it.title)}">${esc(it.title)}</span>
            <span class="item-desc" title="${esc(it.description)}">${esc(it.description)}</span>
          </div>
          <div class="optimizer-target-cell" title="${esc(it.target)}">${esc(it.target)}</div>
          <div class="optimizer-benefit-cell">${esc(it.estimated_benefit || 'Performance')}</div>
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

    apiFetch('/api/actions/execute', {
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
      `• A Windows System Restore Point and registry backup will be created.\n` +
      `• All registry and service changes are recorded in an inverse rollback ledger.\n` +
      `• You can undo this session at any time with 1 click.`
    );
    if (!confirmed) return;

    openDrawer('Applying Optimizations');
    const content = document.getElementById('optimizerDrawerContent');
    content.innerHTML = `
      <div style="padding:15px;color:var(--primary);">
        <p>Creating System Restore Point and applying optimizations...</p>
        <p style="font-size:11px;color:var(--text-dim);">Please wait, this may take a few moments.</p>
      </div>
    `;

    apiFetch('/api/actions/execute', {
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
    const failedCount = actions.filter(a => a.status === 'FAILED').length;

    let html = `
      <div style="display:flex;gap:12px;margin-bottom:14px;">
        <div class="optimizer-hw-card" style="flex:1;">
          <span class="hw-title">${isDryRun ? 'Simulated' : 'Applied'}</span>
          <span class="hw-val" style="color:var(--good);">${successCount}</span>
        </div>
        <div class="optimizer-hw-card" style="flex:1;">
          <span class="hw-title">Already Set</span>
          <span class="hw-val" style="color:var(--text-dim);">${skippedCount}</span>
        </div>
        <div class="optimizer-hw-card" style="flex:1;">
          <span class="hw-title">Failed</span>
          <span class="hw-val" style="color:var(--risk);">${failedCount}</span>
        </div>
      </div>
    `;

    if (res.ledger_id && !isDryRun) {
      html += `
        <div class="notice" style="margin-bottom:14px;">
          <b>Rollback Session Saved:</b><br>
          <code style="font-size:11px;">${esc(res.ledger_id)}</code><br>
          <small>Reversible ledger stored with SHA-256 integrity signature.</small>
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
    const token = getToken();
    const url = `/api/actions/export-intune${token ? `?token=${encodeURIComponent(token)}` : ''}`;
    window.location.href = url;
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
