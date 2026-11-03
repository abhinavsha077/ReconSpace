/**
 * ReconSpace Windows PC Audit & Benchmark UI Engine
 */
(function(window) {
  'use strict';

  let currentReport = null;
  let activeScanId = null;
  let activeFilter = 'all';
  let activeCategory = 'all';
  let activeSeverity = 'all';
  let searchQuery = '';
  let currentPageNum = 1;
  const pageSize = 50;

  let availableProfiles = [];
  let selectedProfileId = 'cis-win11-v3-l1';
  let selectedMode = 'effective'; // 'effective' or 'conformance'
  let includeElevated = false;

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
    loadProfiles();
    bindEvents();
    // Check if there is an existing report on load
    apiFetch('/api/benchmark/reports/latest')
      .then(res => res.ok ? res.json() : null)
      .then(data => {
        if (data && data.report_id) {
          currentReport = data;
          renderDashboard();
        }
      })
      .catch(() => {});
  }

  function loadProfiles() {
    apiFetch('/api/benchmark/profiles')
      .then(res => res.json())
      .then(data => {
        availableProfiles = data.profiles || [];
        const sel = document.getElementById('benchmarkProfileSelect');
        if (sel) {
          sel.innerHTML = availableProfiles.map(p =>
            `<option value="${esc(p.profile_id)}" ${p.profile_id === selectedProfileId ? 'selected' : ''}>${esc(p.title)}</option>`
          ).join('');
        }
      })
      .catch(err => console.error('Failed to load benchmark profiles:', err));
  }

  function bindEvents() {
    const sel = document.getElementById('benchmarkProfileSelect');
    if (sel) {
      sel.addEventListener('change', e => {
        selectedProfileId = e.target.value;
      });
    }

    const btnEffective = document.getElementById('benchmarkModeEffective');
    const btnConformance = document.getElementById('benchmarkModeConformance');
    if (btnEffective && btnConformance) {
      btnEffective.addEventListener('click', () => {
        selectedMode = 'effective';
        btnEffective.classList.add('active');
        btnConformance.classList.remove('active');
        if (currentReport) startAudit();
      });
      btnConformance.addEventListener('click', () => {
        selectedMode = 'conformance';
        btnConformance.classList.add('active');
        btnEffective.classList.remove('active');
        if (currentReport) startAudit();
      });
    }

    const elevCheck = document.getElementById('benchmarkElevatedCheck');
    if (elevCheck) {
      elevCheck.addEventListener('change', e => {
        includeElevated = e.target.checked;
      });
    }

    const runBtn = document.getElementById('benchmarkRunBtn');
    if (runBtn) {
      runBtn.addEventListener('click', startAudit);
    }

    const searchInput = document.getElementById('benchmarkSearchInput');
    if (searchInput) {
      searchInput.addEventListener('input', e => {
        searchQuery = e.target.value.toLowerCase().trim();
        currentPageNum = 1;
        renderFindingsTable();
      });
    }

    const sevFilter = document.getElementById('benchmarkSeverityFilter');
    if (sevFilter) {
      sevFilter.addEventListener('change', e => {
        activeSeverity = e.target.value;
        currentPageNum = 1;
        renderFindingsTable();
      });
    }
  }

  function startAudit() {
    const runBtn = document.getElementById('benchmarkRunBtn');
    if (runBtn) {
      runBtn.disabled = true;
      runBtn.innerHTML = '✦ Running Audit...';
    }

    apiFetch('/api/benchmark/scans', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        profiles: [selectedProfileId],
        mode: selectedMode,
        include_elevated: includeElevated
      })
    })
    .then(res => res.json())
    .then(data => {
      if (data.scan_id) {
        activeScanId = data.scan_id;
        pollScanStatus(data.scan_id);
      } else {
        alert(data.error || 'Failed to start audit scan');
        if (runBtn) {
          runBtn.disabled = false;
          runBtn.innerHTML = '✦ Run Benchmark Audit';
        }
      }
    })
    .catch(err => {
      console.error('Audit launch error:', err);
      if (runBtn) {
        runBtn.disabled = false;
        runBtn.innerHTML = '✦ Run Benchmark Audit';
      }
    });
  }

  function pollScanStatus(scanId) {
    const interval = setInterval(() => {
      apiFetch(`/api/benchmark/scans/${scanId}`)
        .then(res => res.json())
        .then(data => {
          if (!data.state || !data.state.running) {
            clearInterval(interval);
            const reportId = data.report_id || (data.state && data.state.current_report_id);
            if (reportId) {
              fetchReport(reportId);
            }
            const runBtn = document.getElementById('benchmarkRunBtn');
            if (runBtn) {
              runBtn.disabled = false;
              runBtn.innerHTML = '✦ Run Benchmark Audit';
            }
          }
        })
        .catch(() => {
          clearInterval(interval);
          const runBtn = document.getElementById('benchmarkRunBtn');
          if (runBtn) {
            runBtn.disabled = false;
            runBtn.innerHTML = '✦ Run Benchmark Audit';
          }
        });
    }, 600);
  }

  function fetchReport(reportId) {
    apiFetch(`/api/benchmark/reports/${reportId}`)
      .then(res => res.json())
      .then(report => {
        currentReport = report;
        renderDashboard();
      });
  }

  function renderDashboard() {
    if (!currentReport) return;
    const heroEl = document.getElementById('benchmarkHero');
    if (!heroEl) return;
    heroEl.classList.remove('hidden');

    const score = currentReport.scores || {};
    const compPct = score.compliance_pct !== null && score.compliance_pct !== undefined ? score.compliance_pct : '--';
    const covPct = score.coverage_pct !== null && score.coverage_pct !== undefined ? score.coverage_pct : '--';
    const grade = score.grade || 'N/A';

    // Donut math (circumference = 2 * PI * r, r=54, C ~ 339.29)
    const circ = 339.29;
    const strokeVal = compPct !== '--' ? (score.compliance_pct / 100) * circ : 0;
    const donutFill = document.getElementById('benchmarkDonutFill');
    if (donutFill) {
      donutFill.setAttribute('stroke-dasharray', `${strokeVal} ${circ}`);
    }

    const pctEl = document.getElementById('benchmarkGaugePct');
    if (pctEl) pctEl.innerText = compPct !== '--' ? `${compPct}%` : 'N/A';

    const gradeEl = document.getElementById('benchmarkGaugeGrade');
    if (gradeEl) {
      gradeEl.innerText = `Grade ${grade}`;
      gradeEl.className = 'benchmark-gauge-grade ' + (
        grade.startsWith('A') ? 'grade-a' :
        grade.startsWith('B') ? 'grade-b' :
        grade.startsWith('C') ? 'grade-c' : 'grade-f'
      );
    }

    // Coverage readout
    const covFill = document.getElementById('benchmarkCovFill');
    if (covFill) covFill.style.width = covPct !== '--' ? `${covPct}%` : '0%';

    const covText = document.getElementById('benchmarkCovText');
    if (covText) covText.innerText = `${covPct}% Evaluated (${score.evaluated_weight || 0} / ${score.total_applicable_weight || 0} weight)`;

    const counts = score.counts || {};
    const statsChip = document.getElementById('benchmarkStatChips');
    if (statsChip) {
      statsChip.innerHTML = `
        <div class="benchmark-stat-chip"><b>${counts.pass || 0}</b> Passed</div>
        <div class="benchmark-stat-chip"><b>${counts.fail || 0}</b> Failed</div>
        <div class="benchmark-stat-chip"><b>${counts.requires_elevation || 0}</b> Need Admin (Neutral)</div>
        <div class="benchmark-stat-chip"><b>${counts.unknown || 0}</b> Unknown</div>
        <div class="benchmark-stat-chip"><b>${counts.not_applicable || 0}</b> N/A</div>
      `;
    }

    // Critical gaps
    const gapAlert = document.getElementById('benchmarkGapAlert');
    if (gapAlert) {
      if (score.critical_gap_count > 0) {
        gapAlert.classList.remove('hidden');
        gapAlert.innerHTML = `⚠ <strong>${score.critical_gap_count} Critical Protection Gap${score.critical_gap_count > 1 ? 's' : ''}</strong> identified. Review high-priority remediations.`;
      } else {
        gapAlert.classList.add('hidden');
      }
    }

    renderCategoryCards();
    renderFindingsTable();
  }

  function renderCategoryCards() {
    const grid = document.getElementById('benchmarkCategoriesGrid');
    if (!grid || !currentReport || !currentReport.scores) return;

    const cats = currentReport.scores.categories || {};
    grid.innerHTML = Object.entries(cats).map(([key, c]) => {
      const cPct = c.compliance_pct !== null && c.compliance_pct !== undefined ? `${c.compliance_pct}%` : '--';
      const isSel = activeCategory === key;
      return `
        <div class="benchmark-cat-card ${isSel ? 'active' : ''}" onclick="window.BenchmarkUI.setCategory('${key}')">
          <div class="benchmark-cat-header">
            <span class="benchmark-cat-title">${esc(c.display_name)}</span>
            <span class="benchmark-cat-score">${cPct}</span>
          </div>
          <div class="benchmark-progress-track">
            <div class="benchmark-progress-fill" style="width:${c.compliance_pct || 0}%"></div>
          </div>
          <div class="benchmark-cat-meta">
            ${c.pass_count} passed &middot; ${c.fail_count} failed &middot; ${c.requires_elevation_count} need admin
          </div>
        </div>
      `;
    }).join('');
  }

  function setCategory(catKey) {
    activeCategory = (activeCategory === catKey) ? 'all' : catKey;
    currentPageNum = 1;
    renderCategoryCards();
    renderFindingsTable();
  }

  function setFilter(filterKey) {
    activeFilter = filterKey;
    currentPageNum = 1;
    document.querySelectorAll('.benchmark-pill').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.filter === filterKey);
    });
    renderFindingsTable();
  }

  function getFilteredAssessments() {
    if (!currentReport || !currentReport.assessments) return [];
    return currentReport.assessments.filter(item => {
      // Status pill filter
      if (activeFilter === 'fail' && item.status !== 'FAIL') return false;
      if (activeFilter === 'pass' && item.status !== 'PASS') return false;
      if (activeFilter === 'elev' && item.status !== 'REQUIRES_ELEVATION') return false;
      if (activeFilter === 'unresolved' && !['UNKNOWN', 'ERROR', 'UNSUPPORTED', 'CANCELLED'].includes(item.status)) return false;

      // Category filter
      if (activeCategory !== 'all' && item.category !== activeCategory) return false;

      // Severity filter
      if (activeSeverity !== 'all' && item.severity !== activeSeverity) return false;

      // Search query
      if (searchQuery) {
        const text = `${item.title} ${item.rule_id} ${item.description || ''}`.toLowerCase();
        if (!text.includes(searchQuery)) return false;
      }

      return true;
    });
  }

  function renderFindingsTable() {
    const tbody = document.getElementById('benchmarkFindingsTbody');
    const countEl = document.getElementById('benchmarkFilteredCount');
    if (!tbody || !currentReport) return;

    const filtered = getFilteredAssessments();
    if (countEl) countEl.innerText = `Showing ${filtered.length} of ${currentReport.assessments.length} checks`;

    // Sort order: Critical/High fails first, then other fails, elevate needed, unresolved, pass
    const statusOrder = { FAIL: 1, REQUIRES_ELEVATION: 2, ERROR: 3, UNKNOWN: 4, PASS: 5, NOT_APPLICABLE: 6 };
    const sevOrder = { critical: 1, high: 2, medium: 3, low: 4, info: 5 };

    filtered.sort((a, b) => {
      const sDiff = (statusOrder[a.status] || 9) - (statusOrder[b.status] || 9);
      if (sDiff !== 0) return sDiff;
      const sevDiff = (sevOrder[a.severity] || 9) - (sevOrder[b.severity] || 9);
      if (sevDiff !== 0) return sevDiff;
      return a.title.localeCompare(b.title);
    });

    const startIdx = (currentPageNum - 1) * pageSize;
    const pageItems = filtered.slice(startIdx, startIdx + pageSize);

    if (pageItems.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:32px;color:var(--text-dim)">No matching audit findings found.</td></tr>`;
      return;
    }

    tbody.innerHTML = pageItems.map(item => {
      const badgeClass =
        item.status === 'PASS' ? 'status-pass' :
        item.status === 'FAIL' ? 'status-fail' :
        item.status === 'REQUIRES_ELEVATION' ? 'status-elev' : 'status-unkn';

      const prov = item.provenance ? `<span class="benchmark-provenance-tag">${esc(item.provenance.replace('_', ' '))}</span>` : '';

      return `
        <tr>
          <td><span class="benchmark-status-badge ${badgeClass}">${item.status}</span></td>
          <td>
            <strong>${esc(item.title)}</strong><br>
            <small style="color:var(--text-dim)">${esc(item.rule_id)} &middot; ${esc(item.category)}</small>
            <div>${prov}</div>
          </td>
          <td><span style="font-weight:700;font-size:11px;text-transform:uppercase">${esc(item.severity)}</span></td>
          <td><code>${esc(String(item.observed).slice(0, 50))}</code></td>
          <td><code>${esc(String(item.expected).slice(0, 50))}</code></td>
          <td>
            <button type="button" class="secondary" style="font-size:12px;padding:4px 10px" onclick="window.BenchmarkUI.openDrawer('${esc(item.id)}')">
              Review &rarr;
            </button>
          </td>
        </tr>
      `;
    }).join('');
  }

  function openDrawer(assessmentId) {
    if (!currentReport || !currentReport.assessments) return;
    const item = currentReport.assessments.find(a => a.id === assessmentId);
    if (!item) return;

    const drawer = document.getElementById('benchmarkDrawer');
    const backdrop = document.getElementById('benchmarkDrawerBackdrop');
    const content = document.getElementById('benchmarkDrawerContent');
    if (!drawer || !content) return;

    const rem = item.remediation || {};
    const psCode = rem.powershell_script ? `
      <h4>PowerShell Remediation</h4>
      <div class="benchmark-code-block">
        <button class="benchmark-copy-btn" onclick="window.BenchmarkUI.copyCode(this, '${esc(encodeURIComponent(rem.powershell_script))}')">Copy</button>
        ${esc(rem.powershell_script)}
      </div>
    ` : '';

    const regCode = rem.reg_script ? `
      <h4>Registry (.reg) Snippet</h4>
      <div class="benchmark-code-block">
        <button class="benchmark-copy-btn" onclick="window.BenchmarkUI.copyCode(this, '${esc(encodeURIComponent(rem.reg_script))}')">Copy</button>
        ${esc(rem.reg_script)}
      </div>
    ` : '';

    const manualSteps = rem.manual_steps ? `
      <h4>Manual Action Instructions</h4>
      <p style="font-size:13px;line-height:1.5">${esc(rem.manual_steps)}</p>
    ` : '';

    content.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:flex-start">
        <span class="benchmark-status-badge ${item.status === 'PASS' ? 'status-pass' : 'status-fail'}">${item.status}</span>
        <button type="button" class="secondary" style="padding:4px 8px" onclick="window.BenchmarkUI.closeDrawer()">&times;</button>
      </div>
      <h2 style="margin:12px 0 6px 0;font-size:18px">${esc(item.title)}</h2>
      <p style="color:var(--text-dim);font-size:13px;margin-bottom:16px">${esc(item.description)}</p>

      <div style="background:rgba(255,255,255,0.03);padding:12px;border-radius:8px;border:1px solid rgba(255,255,255,0.06);margin-bottom:16px;font-size:13px">
        <div><strong>Observed:</strong> <code>${esc(String(item.observed))}</code></div>
        <div style="margin-top:6px"><strong>Expected:</strong> <code>${esc(String(item.expected))}</code></div>
        <div style="margin-top:6px"><strong>Provenance:</strong> ${esc(item.provenance || 'None')}</div>
        <div style="margin-top:6px"><strong>Reason:</strong> ${esc(item.reason_text || '')}</div>
      </div>

      <div style="margin-bottom:16px">
        <h4>Impact &amp; Risk</h4>
        <p style="font-size:13px;color:var(--text-dim)">${esc(rem.impact || 'Applies security configuration to meet baseline.')}</p>
        <div style="font-size:12px;margin-top:4px">
          Risk: <b>${esc(rem.risk || 'Low')}</b> &middot;
          Elevation Needed: <b>${rem.requires_elevation ? 'Yes (Admin)' : 'No'}</b> &middot;
          Restart: <b>${esc(rem.restart || 'None')}</b>
        </div>
      </div>

      ${psCode}
      ${regCode}
      ${manualSteps}
    `;

    drawer.classList.add('open');
    if (backdrop) backdrop.classList.add('open');
  }

  function closeDrawer() {
    const drawer = document.getElementById('benchmarkDrawer');
    const backdrop = document.getElementById('benchmarkDrawerBackdrop');
    if (drawer) drawer.classList.remove('open');
    if (backdrop) backdrop.classList.remove('open');
  }

  function copyCode(btn, encodedText) {
    const text = decodeURIComponent(encodedText);
    navigator.clipboard.writeText(text).then(() => {
      const orig = btn.innerText;
      btn.innerText = 'Copied!';
      setTimeout(() => { btn.innerText = orig; }, 2000);
    });
  }

  function exportReport(fmt) {
    if (!currentReport || !currentReport.report_id) {
      alert('Please run an audit scan first.');
      return;
    }
    apiFetch(`/api/benchmark/reports/${currentReport.report_id}/export`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ format: fmt, redact: true })
    })
    .then(res => res.blob())
    .then(blob => {
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `reconspace-benchmark-${currentReport.report_id}.${fmt}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    })
    .catch(err => alert('Export failed: ' + err));
  }

  window.BenchmarkUI = {
    init,
    startAudit,
    setFilter,
    setCategory,
    openDrawer,
    closeDrawer,
    copyCode,
    exportReport
  };

  document.addEventListener('DOMContentLoaded', init);
})(window);
