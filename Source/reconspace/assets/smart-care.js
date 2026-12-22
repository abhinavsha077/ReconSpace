/* Smart Care: scan the usual places, review, move to the Recycle Bin.
   Only item IDs are sent back; the server looks up and re-checks every path. */
const SmartCare = (() => {
  const VIEWS = {
    cleanup: {title: 'Cleanup', art: 'cleanup', empty: 'No junk found in the usual places.'},
    clutter: {title: 'My Clutter', art: 'clutter', empty: 'No large, old or duplicate files found.'},
    protection: {title: 'Protection', art: 'protection', empty: 'Nothing to clear.'},
    performance: {title: 'Performance', art: 'performance'},
    applications: {title: 'Applications', art: 'applications'},
  };
  const WARNINGS = {
    browser_cookies: 'Removing cookies signs you out of websites.',
    browser_history: 'Your browsing history will be cleared.',
    recent_items: 'Your list of recently opened files will be cleared.',
  };
  let result = null, scanning = false, cleaning = false, progress = null, view = 'home';
  let finished = null, note = null, tasks = null, updates = null, busy = '', filter = '', animate = false;
  const selected = new Set(), active = {};

  const root = () => document.querySelector('#smartCare');
  const live = () => currentPage === 'care' && root();
  const plural = (n, word) => `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`;
  const pickable = item => item.action === 'recycle' && !item.keep;
  const inView = name => (result?.categories || []).filter(c => c.module === name);
  const chosen = cats => cats.flatMap(c => c.items.filter(i => selected.has(i.id)));
  // One file can be in two lists; count its size once.
  const size = items => [...new Map(items.map(i => [i.path, i.size_bytes])).values()].reduce((sum, n) => sum + n, 0);
  const say = (text, bad = false) => { note = text ? {text, bad} : null; render(); };

  function html(){ return '<section id="smartCare" aria-label="Smart Care"></section>'; }

  function init(){
    render();
    if(!result && !scanning) resume();
  }

  // From a section's own landing page: scan if needed, then show that section.
  async function start(name){
    navigatePage('care');
    if(!result && !scanning) await resume();
    if(!result) await scan();
    if(result && !scanning) open(name);
  }

  function accept(data){
    result = data;
    selected.clear();
    data.categories.forEach(c => c.items.forEach(i => { if(i.selected && pickable(i)) selected.add(i.id); }));
    for(const name of ['cleanup', 'clutter', 'protection']) active[name] = (inView(name).find(c => c.items.length) || inView(name)[0])?.id;
  }

  async function resume(){
    try {
      const status = await rsApi('/api/care/status');
      if(status.running){ scanning = true; watch(); }
      else if(status.has_result){ accept(await rsApi('/api/care/result')); render(); }
    } catch(error){ say(error.message, true); }
  }

  async function scan(){
    if(scanning || cleaning) return;
    scanning = true; note = finished = updates = null; view = 'home'; progress = null;
    render();
    try { await rsApi('/api/care/scan', {}); await watch(); }
    catch(error){ scanning = false; say(error.message, true); }
  }

  async function watch(){
    try {
      for(;;){
        const status = await rsApi('/api/care/status');
        progress = status.progress;
        if(!status.running){
          scanning = false;
          if(status.error) return say(status.error, true);
          if(progress.phase === 'cancelled') return say('Scan stopped. Nothing was changed.');
          accept(await rsApi('/api/care/result'));
          animate = true;
          return render();
        }
        render();
        await new Promise(done => setTimeout(done, 350));
      }
    } catch(error){ scanning = false; say(error.message, true); }
  }

  function open(name){ view = name; filter = ''; note = null; render(); window.scrollTo({top: 0, behavior: 'instant'}); if(name === 'performance') loadTasks(); }

  // --- cleaning -------------------------------------------------------------------

  function confirmClean(names){
    const groups = names.flatMap(inView).map(c => ({category: c, items: chosen([c])})).filter(g => g.items.length);
    if(!groups.length) return;
    const all = groups.flatMap(g => g.items), bin = result.inventory.recycle_bin || {}, total = size(all);
    const warnings = groups.map(g => WARNINGS[g.category.id]).filter(Boolean);
    if(all.some(i => /[\\/]OneDrive[^\\/]*[\\/]/i.test(i.path))) warnings.push('Some of these files are in OneDrive, so they are also removed from OneDrive and your other devices.');
    if(bin.capacity_bytes && total + bin.size_bytes > bin.capacity_bytes)
      warnings.push(`Your Recycle Bin holds about ${bytes(bin.capacity_bytes)}. To make room, Windows permanently removes the oldest items in it.`);
    rsDialog(`<h2>Move ${bytes(total)} to the Recycle Bin?</h2>
<p>You can restore these until you empty the Recycle Bin. Files in use are left alone.</p>
${warnings.map(text => `<div class="flow-clean-alert">${esc(text)}</div>`).join('')}
<div class="flow-clean-preview sc-preview">${groups.map(g => `<details><summary><span>${esc(g.category.label)}</span><b>${bytes(size(g.items))}</b></summary>${g.items.map(i => `<code>${esc(i.path)}${i.detail.startsWith('Only ') ? `<br>${esc(i.detail)}` : ''}</code>`).join('')}</details>`).join('')}</div>
<div class="flow-dialog-actions"><button type="button" class="secondary" onclick="rsCloseDialog()">Cancel</button><button type="button" class="primary" id="careGo">Move to Recycle Bin</button></div>`);
    document.querySelector('#careGo').onclick = () => { rsCloseDialog(); clean(all.map(i => i.id)); };
  }

  async function clean(ids){
    cleaning = true; note = null; render();
    try {
      finished = await rsApi('/api/care/clean', {scan_id: result.scan_id, item_ids: ids, confirm: true});
      const gone = new Set(finished.items.filter(r => r.status === 'recycled').map(r => r.path));
      result.categories.forEach(c => { c.items = c.items.filter(i => !gone.has(i.path)); });
      result.inventory.recycle_bin = {...result.inventory.recycle_bin, ...finished.recycle_bin};
      ids.forEach(id => selected.delete(id));
      view = 'home'; animate = true;
    } catch(error){ note = {text: error.message, bad: true}; }
    cleaning = false;
    render();
  }

  // --- small actions --------------------------------------------------------------

  async function act(key, path, body){
    if(busy) return;
    busy = key; note = null; render();
    let text, bad = false;
    try { text = (await rsApi(path, body)).message; }
    catch(error){ text = error.message; bad = true; }
    busy = '';
    say(text, bad);
  }

  async function loadTasks(){
    if(tasks) return;
    try { tasks = (await rsApi('/api/maintenance/status')).status.tasks; render(); }
    catch(error){ say(error.message, true); }
  }

  function runTask(id){
    if(id !== 'restart_explorer') return act(id, '/api/maintenance/run', {task: id});
    rsDialog(`<h2>Restart Explorer?</h2><p>The taskbar disappears for a moment and open folder windows close. Your apps and files are not affected.</p>
<div class="flow-dialog-actions"><button type="button" class="secondary" onclick="rsCloseDialog()">Cancel</button><button type="button" class="primary" id="careGo">Restart Explorer</button></div>`);
    document.querySelector('#careGo').onclick = () => { rsCloseDialog(); act(id, '/api/maintenance/run', {task: id}); };
  }

  async function checkUpdates(){
    busy = 'updates'; note = null; render();
    try { updates = (await rsApi('/api/care/app-updates', {})).items; }
    catch(error){ note = {text: error.message, bad: true}; }
    busy = ''; render();
  }

  // --- views ----------------------------------------------------------------------

  const noteHtml = () => note ? `<div class="sc-banner${note.bad ? ' sc-error' : ''}" role="${note.bad ? 'alert' : 'status'}">${esc(note.text)}</div>` : '';
  const outcomes = rows => rows.length ? `<details class="sc-details"><summary>${plural(rows.length, 'item')} left alone</summary><ul>${rows.map(r => `<li><b>${esc(r.label)}</b>: ${esc(r.detail)}</li>`).join('')}</ul></details>` : '';

  function working(title, text, percent){
    return `<div class="sc-scanning sc-stage" role="status"><div class="sc-orb${percent === null ? ' cleaning' : ''}" style="--p:${percent ?? 0}"><div class="sc-orb-sweep"></div><div class="sc-orb-core">${careArtwork('smart', 'sc-orb-art')}</div>${percent === null ? '' : `<div class="sc-orb-pct">${percent}%</div>`}</div>
      <div class="sc-scan-copy"><h2>${title}</h2><p class="sc-scan-detail">${esc(text)}</p>${percent === null ? '' : '<button type="button" class="secondary" data-do="stop">Stop</button>'}</div></div>`;
  }

  function welcome(){
    return noteHtml() + landingHtml('smart', 'A quick checkup for your PC', 'One scan finds what you can clear and what needs a look. You choose what goes.', [
      ['clean', 'Clean up', 'Temporary files, caches and forgotten downloads'], ['protection', 'Stay protected', 'Microsoft Defender and app permissions'], ['performance', 'Keep it quick', 'Startup apps, small fixes and updates'],
    ], '<button type="button" class="sc-round" data-do="scan">Scan</button><button type="button" class="sc-link" data-page-link="home">Full drive audit</button>');
  }

  function done(){
    const skipped = finished.items.filter(r => r.status !== 'recycled');
    const bin = finished.recycle_bin;
    return `<section class="sc-done sc-stage"><svg class="sc-check" viewBox="0 0 120 120" aria-hidden="true"><circle cx="60" cy="60" r="52"/><path d="M38 62l15 15 30-34"/></svg>
      <h2>${finished.moved_bytes ? `${bytes(finished.moved_bytes)} moved to the Recycle Bin` : 'Nothing was moved'}</h2>
      ${finished.moved_bytes ? '<p>Empty the Recycle Bin to get the space back.</p>' : ''}${outcomes(skipped)}
      <div class="sc-actions">${bin.item_count ? '<button type="button" class="primary" data-do="empty">Empty Recycle Bin…</button>' : ''}<button type="button" class="secondary" data-do="results">Back to results</button></div></section>`;
  }

  function home(){
    const facts = result.inventory, picked = chosen([...inView('cleanup'), ...inView('clutter')]), total = size(picked);
    const found = name => size(inView(name).flatMap(c => c.items.filter(i => !i.keep)));
    const defender = facts.defender || {};
    const tiles = [
      ['cleanup', bytes(found('cleanup')), `${bytes(size(chosen(inView('cleanup'))))} selected`],
      ['clutter', bytes(found('clutter')), `${bytes(size(chosen(inView('clutter'))))} selected`],
      ['protection', defender.protected ? 'Protected' : defender.ok ? 'Check this' : 'Unknown', defender.summary || 'Defender status is unavailable'],
      ['performance', facts.startup_enabled == null ? '—' : plural(facts.startup_enabled, 'startup app'), 'Quick fixes and startup'],
      ['applications', facts.apps == null ? '—' : plural(facts.apps, 'app'), 'Check for updates'],
    ];
    const bin = facts.recycle_bin || {};
    return `${noteHtml()}<section class="sc-results sc-stage"><div class="sc-results-head"><div><h2>${picked.length ? `${bytes(total)} ready to clean` : 'Nothing selected'}</h2><p>Open a tile to see and change what is selected.</p></div></div>
      <div class="sc-tiles">${tiles.map(([name, value, sub], i) => `<button type="button" class="sc-tile" style="--i:${i}" data-open="${name}"><span class="sc-tile-art">${careArtwork(VIEWS[name].art)}</span><span class="sc-tile-title">${VIEWS[name].title}</span><span class="sc-tile-value">${esc(value)}</span><small>${esc(sub)}</small></button>`).join('')}</div>
      <div class="sc-foot"><span><button type="button" class="sc-link" data-do="scan">Scan again</button></span><button type="button" class="sc-round run" data-do="run" ${picked.length ? '' : 'disabled'}>Clean</button><span><button type="button" class="sc-link" data-do="history">History</button>${bin.item_count ? `<button type="button" class="sc-link" data-do="empty">Empty Recycle Bin (${bytes(bin.size_bytes)})</button>` : ''}</span></div></section>`;
  }

  function manager(name){
    const cats = inView(name), current = cats.find(c => c.id === active[name]) || cats[0];
    const shown = cats.filter(c => c.items.length || c === current);
    const side = [...new Set(shown.map(c => c.group))].map(group => `<div class="sc-group">${esc(group)}</div>${shown.filter(c => c.group === group).map(c => {
      const can = c.items.filter(pickable), on = can.filter(i => selected.has(i.id)).length;
      return `<div class="sc-cat${c === current ? ' active' : ''}"><input type="checkbox" aria-label="Select all in ${esc(c.label)}" data-cat="${c.id}" ${can.length ? '' : 'disabled'} ${on && on === can.length ? 'checked' : ''}><button type="button" data-pick="${c.id}" ${c === current ? 'aria-current="true"' : ''}><span>${esc(c.label)}</span><small>${c.items.length ? bytes(size(c.items.filter(i => !i.keep))) : 'Nothing found'}</small></button></div>`;
    }).join('')}`).join('');
    const term = filter.trim().toLowerCase();
    const rows = current.items.filter(i => !term || (i.label + ' ' + i.path).toLowerCase().includes(term)).map(i => `<label class="sc-item${pickable(i) ? '' : ' keep'}"><input type="checkbox" data-item="${i.id}" ${selected.has(i.id) ? 'checked' : ''} ${pickable(i) ? '' : 'disabled'}><span class="sc-item-main"><b>${esc(i.label)}</b><small title="${esc(i.path)}">${esc(i.path)}</small>${i.detail ? `<small class="sc-item-detail">${esc(i.detail)}</small>` : ''}</span><span class="sc-item-size">${bytes(i.size_bytes)}${i.file_count > 1 ? `<small>${i.file_count.toLocaleString()} items</small>` : ''}</span></label>`).join('');
    const picked = chosen(cats);
    return `<div class="sc-manager"><aside class="sc-cats" aria-label="Categories">${side}</aside><section class="sc-items"><header><h3>${esc(current.label)}</h3><p>${esc(current.description)}</p>${current.error ? `<p class="small">${esc(current.error)}</p>` : ''}${current.id === 'old_windows' && current.items.length ? '<button type="button" class="secondary" data-settings="temp_files">Open Storage settings</button>' : ''}</header>
      ${current.items.length > 8 ? `<div class="sc-toolbar"><input type="search" id="careFilter" aria-label="Filter by name or folder" placeholder="Filter by name or folder" value="${esc(filter)}"></div>` : ''}
      <div class="sc-list">${rows || `<p class="small">${term ? 'No matches.' : VIEWS[name].empty}</p>`}${current.truncated ? '<p class="small">Showing the first 400 items.</p>' : ''}</div>
      <footer class="sc-footer"><span>${plural(picked.length, 'item')} selected, <b>${bytes(size(picked))}</b></span><button type="button" class="primary" data-do="run" ${picked.length ? '' : 'disabled'}>Move to Recycle Bin…</button></footer></section></div>`;
  }

  const row = (title, text, button) => `<div class="sc-row"><span><b>${esc(title)}</b><small>${esc(text)}</small></span>${button}</div>`;
  const button = (label, data, key = '') => `<button type="button" class="secondary" ${data} ${busy ? 'disabled' : ''}>${busy && busy === key ? 'Working…' : label}</button>`;

  function protection(){
    const defender = result.inventory.defender || {}, allowed = result.inventory.permissions || {};
    const ages = [['Definitions updated', defender.definitions_age_days], ['Last quick scan', defender.quick_scan_age_days]].filter(([, days]) => days != null).map(([label, days]) => `${label} ${days ? plural(days, 'day') + ' ago' : 'today'}`).join(' · ');
    return `<div class="sc-cards"><div class="sc-card"><h3>Microsoft Defender</h3><p class="${defender.protected ? 'safe' : 'review'}">${esc(defender.summary || 'Status is unavailable')}</p>${ages ? `<p class="small">${ages}</p>` : ''}<div class="sc-actions">${button('Run quick scan', 'data-defender="quick_scan"', 'quick_scan')}${button('Update definitions', 'data-defender="update"', 'update')}${button('Windows Security', 'data-settings="windows_security"')}</div></div>
      <div class="sc-card"><h3>App permissions</h3>${[['webcam', 'Camera', 'camera'], ['microphone', 'Microphone', 'microphone'], ['location', 'Location', 'location']].map(([key, label, page]) => row(label, `${plural(new Set((allowed[key] || []).map(a => a.name)).size, 'app')} allowed`, button('Manage', `data-settings="${page}"`))).join('')}</div></div>${manager('protection')}`;
  }

  const performanceView = () => `<div class="sc-card">${row('Startup apps', 'Choose what opens when you sign in.', button('Open Apps & Startup', 'data-page-link="manage"'))}${(tasks || []).map(t => row(t.name, t.description, button('Run', `data-task="${esc(t.id)}"`, t.id))).join('') || '<p class="small">Loading quick fixes…</p>'}</div>`;

  function applicationsView(){
    const list = updates === null ? row('App updates', 'Asks winget for newer versions. Uses the internet.', button('Check for updates', 'data-do="updates"', 'updates'))
      : updates.map(u => row(u.name, `${u.version} → ${u.available}`, button('Update', `data-update="${esc(u.id)}"`, u.id))).join('') || '<p>Every app winget knows about is up to date.</p>';
    return `<div class="sc-card">${list}${row('Uninstall apps', 'Remove apps and what they leave behind.', button('Open Apps & Startup', 'data-page-link="manage"'))}</div>`;
  }

  function render(){
    if(!live()) return;
    const host = root();
    document.body.dataset.care = !scanning && !cleaning && result ? view : 'home';
    // While scanning, only the numbers change, so the animation is not restarted.
    const percent = progress?.total ? Math.round(100 * progress.done / progress.total) : 0;
    if(scanning && host.querySelector('.sc-orb-pct')){
      host.querySelector('.sc-orb').style.setProperty('--p', percent);
      host.querySelector('.sc-orb-pct').textContent = percent + '%';
      host.querySelector('.sc-scan-detail').textContent = progress?.detail || '';
      return;
    }
    const scrolled = host.querySelector('.sc-list')?.scrollTop || 0;
    const focus = document.activeElement?.closest?.('#smartCare [data-item],#smartCare [data-cat],#smartCare [data-pick]');
    const focused = focus && ['item', 'cat', 'pick'].map(k => focus.dataset[k] && `[data-${k}="${focus.dataset[k]}"]`).find(Boolean);
    if(scanning) host.innerHTML = working('Checking the usual places', progress?.detail || 'Starting', percent);
    else if(cleaning) host.innerHTML = working('Moving files to the Recycle Bin', 'Large caches can take a few minutes. Files in use are left alone.', null);
    else if(!result) host.innerHTML = welcome();
    else if(view === 'home') host.innerHTML = finished ? done() : home();
    else host.innerHTML = `<div class="sc-module-head"><button type="button" class="secondary" data-open="home">← Results</button><span class="sc-module-art">${careArtwork(VIEWS[view].art)}</span><h2>${VIEWS[view].title}</h2></div>${noteHtml()}${view === 'protection' ? protection() : view === 'performance' ? performanceView() : view === 'applications' ? applicationsView() : manager(view)}`;
    const list = host.querySelector('.sc-list');
    if(list) list.scrollTop = scrolled;
    if(focused) host.querySelector(focused)?.focus({preventScroll: true});
    host.classList.toggle('sc-enter', animate && !CareMotion.reduced());
    animate = false;
  }

  const DO = {
    scan, stop: () => rsApi('/api/care/cancel', {}).catch(error => say(error.message, true)), updates: checkUpdates, empty: confirmEmptyRecycleBin, history: () => showHistory(),
    results: () => { finished = null; render(); }, run: () => confirmClean(view === 'home' ? ['cleanup', 'clutter'] : [view]),
  };
  document.addEventListener('click', event => {
    const target = event.target.closest?.('#smartCare button');
    if(!target) return;
    const d = target.dataset;
    if(d.do) DO[d.do]();
    else if(d.open) open(d.open);
    else if(d.pageLink) navigatePage(d.pageLink);
    else if(d.pick){ active[view] = d.pick; filter = ''; render(); root().querySelector('.sc-list').scrollTop = 0; }
    else if(d.task) runTask(d.task);
    else if(d.update) act(d.update, '/api/care/app-update', {id: d.update});
    else if(d.defender) act(d.defender, '/api/care/defender', {action: d.defender});
    else if(d.settings) act('settings', '/api/care/settings', {page: d.settings});
  });
  document.addEventListener('change', event => {
    const d = event.target.closest?.('#smartCare') ? event.target.dataset : {};
    const items = d.item ? [{id: d.item}] : d.cat ? inView(view).find(c => c.id === d.cat).items.filter(pickable) : [];
    items.forEach(i => event.target.checked ? selected.add(i.id) : selected.delete(i.id));
    if(items.length) render();
  });
  document.addEventListener('input', event => {
    if(event.target.id !== 'careFilter') return;
    filter = event.target.value; render();
    const box = document.querySelector('#careFilter');
    box?.focus(); box?.setSelectionRange(filter.length, filter.length);
  });
  return {html, init, scan, open, start};
})();
