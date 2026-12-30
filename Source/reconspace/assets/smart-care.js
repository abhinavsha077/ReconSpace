/* Smart Care and its five sections: scan, review, move to the Recycle Bin.
   Only item IDs are sent back; the server looks up and re-checks every path. */
const SmartCare = (() => {
  // In scan order. `looking` and `working` name what the active card is doing.
  const VIEWS = {
    cleanup: {title: 'Cleanup', looking: 'Looking for junk…', working: 'Cleaning junk…', done: 'Cleanup complete', empty: 'No junk found in the usual places.'},
    protection: {title: 'Protection', looking: 'Checking your protection…', at: 'Microsoft Defender and app permissions', working: 'Clearing traces…', done: 'Traces cleared', empty: 'Nothing to clear.'},
    performance: {title: 'Performance', looking: 'Examining your system…', at: 'What starts with Windows'},
    applications: {title: 'Applications', looking: 'Counting your apps…', at: 'Installed apps'},
    clutter: {title: 'My Clutter', looking: 'Analyzing your storage…', working: 'Decluttering…', done: 'Clutter cleared', empty: 'No large, old or duplicate files found.'},
  };
  const ORDER = Object.keys(VIEWS), CLEANABLE = ['cleanup', 'protection', 'clutter'];
  const WARNINGS = {
    browser_cookies: 'Removing cookies signs you out of websites.',
    browser_history: 'Your browsing history will be cleared.',
    recent_items: 'Your list of recently opened files will be cleared.',
    removed_apps: 'Folders of removed apps can hold settings and saved games.',
  };
  const DWELL = 900; // The shortest time a card stays lit, so a fast scan can still be followed.

  let result = null, scanning = false, progress = {}, lit = ORDER[0], litAt = 0, stopping = false, restarted = false;
  let job = null, finished = null; // What is being cleaned, and what the last clean did.
  let managing = '', tasks = null, updates = null, busy = '', filter = '', noteTimer = 0;
  const selected = new Set(), active = {}, shown = new Set(); // shown: cards that have had their turn in this scan.

  const root = () => document.querySelector('#smartCare');
  const section = () => VIEWS[currentPage] ? currentPage : '';
  const plural = (n, word) => `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`;
  const pickable = item => item.action === 'recycle' && !item.keep;
  const inView = name => (result?.categories || []).filter(c => c.module === name);
  const found = c => c.items.filter(i => !i.keep);
  const chosen = cats => cats.flatMap(c => c.items.filter(i => selected.has(i.id)));
  // One file can be in two lists; count its size once.
  const size = items => [...new Map(items.map(i => [i.path, i.size_bytes])).values()].reduce((sum, n) => sum + n, 0);

  // A handful of tiny files says more as a number than as a size.
  const amount = items => size(items) < 1e6 && items.length ? plural(items.length, 'item') : bytes(size(items));
  const programs = names => names.map(name => result.program_names[name] || name);
  // What open apps hold back: the apps to close, and what that adds.
  const waiting = cats => { const items = cats.flatMap(c => c.items.filter(i => i.blocked_by.length)); return {items, names: [...new Set(items.flatMap(i => i.blocked_by))]}; };

  function html(){ return '<section id="smartCare" aria-label="Smart Care"></section>'; }

  function init(){
    managing = ''; filter = '';
    render();
    if(!result && !scanning && !restarted) resume();
  }

  // A short message over the page. It leaves by itself unless something went wrong.
  function say(text, bad = false){
    clearTimeout(noteTimer);
    document.querySelector('#careNote')?.remove();
    if(!text || !root()) return;
    root().insertAdjacentHTML('beforeend', `<div id="careNote" class="care-note${bad ? ' bad' : ''}" role="${bad ? 'alert' : 'status'}"><span>${esc(text)}</span><button type="button" data-do="hush" aria-label="Dismiss">✕</button></div>`);
    if(!bad) noteTimer = setTimeout(() => say(''), 6000);
  }

  function accept(data){
    result = data;
    selected.clear();
    data.categories.forEach(c => c.items.forEach(i => { if(i.selected && pickable(i)) selected.add(i.id); }));
    for(const name of CLEANABLE) active[name] = (inView(name).find(c => c.items.length) || inView(name)[0])?.id;
  }

  // --- scanning -------------------------------------------------------------------

  async function resume(){
    try {
      const status = await rsApi('/api/care/status');
      if(status.running){ begin(); await watch(); }
      else if(status.has_result){ accept(await rsApi('/api/care/result')); swap(); }
    } catch(error){ say(error.message, true); }
  }

  function begin(){
    scanning = true; stopping = restarted = false; result = finished = updates = null; managing = ''; progress = {}; shown.clear(); lit = ORDER[0]; litAt = performance.now();
    swap();
  }

  async function scan(){
    if(scanning || job) return;
    begin();
    try { await rsApi('/api/care/scan', {}); await watch(); }
    catch(error){ stopScan(error.message, true); }
  }

  function stopScan(text, bad){ scanning = false; swap('back'); say(text, bad); }

  async function watch(){
    let over = false;
    try {
      for(;;){
        if(!over){
          const status = await rsApi('/api/care/status');
          progress = {...progress, ...status.progress};
          if(!status.running){
            if(status.error) return stopScan(status.error, true);
            if(status.progress.phase === 'cancelled') return stopScan('Scan stopped. Nothing was changed.');
            accept(await rsApi('/api/care/result'));
            over = true;
          }
        }
        // Light the cards one after another. A card is only finished once its part of the scan really is,
        // so a slow one gives way to the others and is lit again later.
        const ready = name => !shown.has(name) && (over || progress.finished?.includes(name));
        if(lit && performance.now() - litAt >= (CareMotion.reduced() ? 0 : DWELL)){
          const next = ready(lit) ? (shown.add(lit), ORDER.find(ready) || ORDER.find(name => !shown.has(name))) : ORDER.find(ready) || lit;
          if(next !== lit){ lit = next; litAt = performance.now(); }
        }
        if(over && (!lit || section() || document.hidden)) break;
        render();
        await new Promise(done => setTimeout(done, over ? 120 : 250));
      }
      scanning = false;
      if(section()) swap(); else render();
    } catch(error){ stopScan(error.message, true); }
  }

  // --- cleaning -------------------------------------------------------------------

  function confirmClean(cats){
    const groups = cats.map(c => ({category: c, items: chosen([c])})).filter(g => g.items.length);
    if(!groups.length || job || busy === 'close') return;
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
    document.querySelector('#careGo').onclick = () => { rsCloseDialog(); clean(groups); };
  }

  async function clean(groups){
    const ids = groups.flatMap(g => g.items.map(i => i.id));
    job = {groups: groups.map(g => ({module: g.category.module, label: g.category.label, bytes: size(g.items), ids: g.items.map(i => i.id)})), cleaned: new Set()};
    finished = null; managing = '';
    if(section()) swap(); else render();
    const started = performance.now();
    const poll = setInterval(async () => {
      try { (await rsApi('/api/care/status')).cleaned.forEach(id => job?.cleaned.add(id)); if(job) render(); } catch {}
    }, 300);
    try {
      const outcome = await rsApi('/api/care/clean', {scan_id: result.scan_id, item_ids: ids, confirm: true});
      clearInterval(poll);
      ids.forEach(id => job.cleaned.add(id)); render();
      await new Promise(done => setTimeout(done, CareMotion.reduced() ? 0 : Math.max(500, 1400 - (performance.now() - started))));
      const gone = new Set(outcome.items.filter(r => r.status === 'recycled').map(r => r.path)), moved = {};
      const module = new Map(job.groups.flatMap(g => g.ids.map(id => [id, g.module])));
      outcome.items.forEach(r => { const name = module.get(r.id); moved[name] = (moved[name] || 0) + (r.moved_bytes || 0); });
      result.categories.forEach(c => { c.items = c.items.filter(i => !gone.has(i.path)); });
      result.inventory.recycle_bin = {...result.inventory.recycle_bin, ...outcome.recycle_bin};
      ids.forEach(id => selected.delete(id));
      finished = {...outcome, moved};
      job = null;
      if(section()) swap(); else render();
    } catch(error){ clearInterval(poll); job = null; swap(); say(error.message, true); }
  }

  function showLog(){
    const rows = finished.items.map(r => `<div class="flow-clean-path"><span>${r.status === 'recycled' ? `${bytes(r.moved_bytes)} moved` : 'Left alone'}</span><code>${esc(r.label)}${r.detail ? `<br>${esc(r.detail)}` : ''}</code></div>`).join('');
    rsDialog(`<h2>What happened</h2><p>${bytes(finished.moved_bytes)} moved to the Recycle Bin.</p><div class="flow-clean-preview sc-preview">${rows}</div><div class="flow-dialog-actions"><button type="button" onclick="rsCloseDialog()">Close</button></div>`);
  }

  // --- closing apps and keeping items ---------------------------------------------

  function confirmClose(cats){
    const {names} = waiting(cats), items = cats.flatMap(c => c.items);
    if(!names.length || busy || job) return;
    const choices = names.map(name => ({name, label: programs([name])[0], bytes: size(items.filter(i => i.blocked_by.includes(name)))})).sort((a, b) => b.bytes - a.bytes);
    rsDialog(`<h2>Close ${choices.length === 1 ? esc(choices[0].label) : 'these apps'} to clean more?</h2>
<p>Save your work first. Each app closes as if you pressed its X, and open tabs may not come back.</p>
<div class="flow-clean-preview sc-preview sc-apps">${choices.map(c => `<label><input type="checkbox" value="${esc(c.name)}" checked><span>${esc(c.label)}</span><b>${bytes(c.bytes)}</b></label>`).join('')}</div>
<div class="flow-dialog-actions"><button type="button" class="secondary" autofocus onclick="rsCloseDialog()">Cancel</button><button type="button" class="primary" id="careGo">Close ${choices.length === 1 ? 'app' : 'apps'}</button></div>`);
    const go = document.querySelector('#careGo'), picked = () => [...document.querySelectorAll('.sc-apps input:checked')].map(box => box.value);
    document.querySelector('.sc-apps').onchange = () => { go.disabled = !picked().length; };
    go.onclick = () => { const names = picked(); rsCloseDialog(); closeApps(names); };
  }

  async function closeApps(names){
    busy = 'close'; say('Waiting for the apps to close…'); render();
    let text, bad = false;
    try {
      const held = new Set(waiting(result.categories).items.map(i => i.id)), before = size(chosen(result.categories));
      const outcome = await rsApi('/api/care/close-apps', {scan_id: result.scan_id, programs: names, confirm: true});
      result.categories = outcome.categories;
      const now = new Map(result.categories.flatMap(c => c.items).map(i => [i.id, i]));
      [...selected].forEach(id => { if(!now.has(id) || !pickable(now.get(id))) selected.delete(id); });
      held.forEach(id => { const item = now.get(id); if(item?.selected && pickable(item)) selected.add(id); });
      const added = size(chosen(result.categories)) - before;
      bad = outcome.still_open.length > 0;
      text = bad ? `${sentence(outcome.still_open)} ${outcome.still_open.length === 1 ? 'is' : 'are'} still open. Quit ${outcome.still_open.length === 1 ? 'it' : 'them'} from the icon next to the clock, then try again.`
        : added > 0 ? `Closed. ${bytes(added)} more is ready to clean.` : 'Closed. The new items are ready to review.';
    } catch(error){ text = error.message; bad = true; }
    busy = ''; render(); say(text, bad);
  }

  const sentence = names => names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} and ${names.at(-1)}`;

  async function keep(id){
    if(busy || job) return;
    busy = 'keep';
    let text, bad = false;
    try {
      const {path} = await rsApi('/api/care/keep', {scan_id: result.scan_id, id});
      const gone = result.categories.flatMap(c => c.items).filter(i => i.path.toLowerCase() === path.toLowerCase());
      gone.forEach(i => selected.delete(i.id));
      result.categories.forEach(c => { c.items = c.items.filter(i => !gone.includes(i)); });
      text = `Kept. ${gone[0]?.label || 'It'} will not be suggested again. You can change this in My Activity.`;
    } catch(error){ text = error.message; bad = true; }
    busy = ''; render(); say(text, bad);
  }

  // --- small actions --------------------------------------------------------------

  async function act(key, path, body){
    if(busy) return;
    busy = key; say(''); render();
    let text, bad = false;
    try { text = (await rsApi(path, body)).message; }
    catch(error){ text = error.message; bad = true; }
    busy = '';
    render();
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
    if(busy) return;
    busy = 'updates'; say(''); render();
    let problem = '';
    try { updates = (await rsApi('/api/care/app-updates', {})).items; }
    catch(error){ problem = error.message; }
    busy = ''; render();
    if(problem) say(problem, true);
  }

  // --- pieces ---------------------------------------------------------------------

  const button = (label, data, {key = '', main = false} = {}) => `<button type="button" class="pill${main ? ' main' : ''}" ${data} ${busy ? 'disabled' : ''}>${busy && busy === key ? 'Working…' : label}</button>`;
  const closeButton = (cats, main = false) => {
    const {items, names} = waiting(cats);
    return names.length ? button(`Close ${names.length === 1 ? esc(programs(names)[0]) : plural(names.length, 'app')} to add ${bytes(size(items))}`, `data-close="${cats.length === 1 ? cats[0].id : ''}"`, {key: 'close', main}) : '';
  };
  const row = (title, text, action) => `<div class="sc-row"><span><b>${esc(title)}</b><small>${esc(text)}</small></span>${action}</div>`;
  const back = (label, data) => `<button type="button" class="care-back" ${data}><svg viewBox="0 0 12 12" aria-hidden="true"><path d="M7.5 2 3.5 6l4 4"/></svg>${label}</button>`;
  const round = (label, data, extra = '') => `<button type="button" class="sc-round" ${data} ${extra}><i class="ring" aria-hidden="true"></i><span>${label}</span></button>`;
  // The ring follows the scan, but never runs ahead of the card that is lit.
  const percent = () => Math.min(progress.total ? 100 * progress.done / progress.total : 0, section() ? 100 : 100 * (shown.size + 1) / ORDER.length);

  function facts(name){
    const host = result.inventory, defender = host.defender || {}, cats = inView(name), total = size(cats.flatMap(found)), picked = size(chosen(cats));
    if(name === 'cleanup') return total ? [`${bytes(picked || total)} of junk`, picked ? 'to clean' : 'to review'] : ['No junk', 'All clear'];
    if(name === 'clutter') return total ? [amount(picked ? chosen(cats) : cats.flatMap(found)), picked ? 'to remove' : 'to review'] : ['No clutter', 'All clear'];
    if(name === 'protection') return [defender.protected ? 'Protected' : defender.ok ? 'Needs a look' : 'Unknown', defender.ok ? 'Microsoft Defender' : 'Defender status is unavailable'];
    if(name === 'performance') return [host.startup_enabled == null ? 'Quick fixes' : plural(host.startup_enabled, 'startup app'), 'to review'];
    return [host.apps == null ? 'Your apps' : plural(host.apps, 'app'), 'to check for updates'];
  }

  // --- the board: five cards that stay on screen from scan to finish ----------------

  function board(){
    const card = name => `<article class="tile" data-tile="${name}"><div class="tile-art">${careArtwork(name)}</div><h3 class="tile-name">${VIEWS[name].title}</h3><h2 class="tile-now"></h2><p class="tile-detail"></p><ul class="tile-list"></ul><div class="tile-found"><b></b><small></small></div><button type="button" class="pill tile-review" data-open="${name}" aria-label="Review ${VIEWS[name].title}">Review</button></article>`;
    return `<section class="board"><header class="board-head">${back('Start over', 'data-do="restart"')}<h2 tabindex="-1"></h2></header><div class="board-rows"><div class="board-row">${ORDER.slice(0, 3).map(card).join('')}</div><div class="board-row">${ORDER.slice(3).map(card).join('')}</div></div><footer class="board-foot"><span class="foot-left"></span>${round('Stop', '')}<span class="foot-right"></span></footer></section>`;
  }

  const put = (host, text) => { if(host.textContent !== text) host.textContent = text; };
  const listRow = (g, state) => `<li data-state="${state}"><span>${esc(g.label)}</span><small>${bytes(g.bytes)}</small><i aria-hidden="true"></i></li>`;
  const complete = g => g.ids.every(id => job.cleaned.has(id));

  function paintBoard(host){
    const state = scanning ? 'scan' : job ? 'clean' : finished ? 'done' : 'review';
    const el = host.querySelector('.board'), picked = result ? chosen(['cleanup', 'clutter'].flatMap(inView)) : [];
    const working = job && job.groups.find(g => !complete(g))?.module;
    el.dataset.state = state;
    if(state === 'review') put(el.querySelector('.board-head h2'), picked.length ? `${bytes(size(picked))} is ready to go. Look what we found:` : 'Here is what we found:');
    if(state === 'done') put(el.querySelector('.board-head h2'), finished.moved_bytes ? `All done. ${bytes(finished.moved_bytes)} is in the Recycle Bin.` : 'Nothing was moved.');
    let bright = '';
    ORDER.forEach(name => {
      const tile = el.querySelector(`[data-tile="${name}"]`), groups = job?.groups.filter(g => g.module === name) || [];
      let mode = 'found', text = result ? facts(name) : ['Checked', ''];
      if(state === 'scan'){
        mode = shown.has(name) ? 'found' : name === lit ? 'active' : 'wait';
        if(mode === 'active'){ put(tile.querySelector('.tile-now'), VIEWS[name].looking); put(tile.querySelector('.tile-detail'), VIEWS[name].at || (result ? '' : progress.detail || 'Starting')); }
      } else if(state === 'clean' && groups.length){
        mode = name === working ? 'active' : 'found';
        const left = groups.findIndex(g => !complete(g)), from = Math.max(0, Math.min((left < 0 ? groups.length : left) - 2, groups.length - 5));
        text = [bytes(groups.reduce((sum, g) => sum + g.bytes, 0)), left < 0 ? 'Moved' : 'Waiting…'];
        put(tile.querySelector('.tile-now'), VIEWS[name].working);
        const rows = groups.map((g, at) => listRow(g, complete(g) ? 'done' : at === left ? 'now' : 'wait')).slice(from, from + 5).join('');
        const list = tile.querySelector('.tile-list');
        if(list.dataset.rows !== rows){ list.dataset.rows = rows; list.innerHTML = rows; }
      } else if(state === 'done' && finished.moved[name]) text = [bytes(finished.moved[name]), 'Moved'];
      if(mode === 'active') bright = name;
      tile.dataset.mode = mode;
      tile.classList.toggle('listing', state === 'clean');
      tile.classList.toggle('good', text[1] === 'Moved');
      put(tile.querySelector('.tile-found b'), text[0]);
      put(tile.querySelector('.tile-found small'), text[1]);
      tile.querySelector('.tile-review').disabled = state === 'scan' || state === 'clean';
    });
    el.dataset.lit = !bright ? '' : ORDER.indexOf(bright) < 3 ? 'top' : 'bottom';
    const go = el.querySelector('.sc-round'), bin = result?.inventory.recycle_bin || {};
    const [label, action, off] = {scan: ['Stop', 'stop', stopping], clean: ['Cleaning', '', true], review: ['Clean', 'run', !picked.length || busy === 'close'], done: ['Done', 'results', false]}[state];
    put(go.querySelector('span'), label); go.dataset.do = action; go.disabled = off;
    go.dataset.ring = state === 'scan' ? 'progress' : state === 'clean' ? 'busy' : '';
    go.style.setProperty('--p', state === 'scan' ? percent() : 0);
    const foot = {review: [closeButton(inView('cleanup')), bin.item_count ? button(`Empty Recycle Bin (${bytes(bin.size_bytes)})`, 'data-do="empty"') : ''], done: [button('View log', 'data-do="log"'), bin.item_count ? button('Empty Recycle Bin…', 'data-do="empty"', {main: true}) : '']}[state] || ['', ''];
    ['.foot-left', '.foot-right'].forEach((s, i) => { const at = el.querySelector(s); if(at.dataset.html !== foot[i]){ at.dataset.html = foot[i]; at.innerHTML = foot[i]; } });
  }

  // --- one section at a time --------------------------------------------------------

  // The big glass card used while a section works and when it is done.
  function stage(name, title, body, foot){
    return `<section class="stage-card"><div class="stage-art">${careArtwork(name)}</div><div class="stage-copy"><h2 tabindex="-1">${title}</h2>${body}</div>${foot ? `<footer>${foot}</footer>` : ''}</section>`;
  }

  function sectionScan(name){
    return `<section class="solo"><div class="solo-art">${careArtwork(name)}</div><h2>${VIEWS[name].looking}</h2><p class="solo-detail">${esc(VIEWS[name].at || progress.detail || 'Starting')}</p>${round('Stop', 'data-do="stop"', 'data-ring="progress"')}</section>`;
  }

  function sectionClean(name){
    return stage(name, VIEWS[name].working, `<ul class="tile-list">${job.groups.map((g, i) => listRow(g, i ? 'wait' : 'now')).join('')}</ul>`);
  }

  function sectionDone(name){
    const bin = finished.recycle_bin || {};
    return stage(name, finished.moved_bytes ? VIEWS[name].done : 'Nothing was moved', finished.moved_bytes ? `<p class="stage-fact"><b>${bytes(finished.moved_bytes)}</b><small>moved to the Recycle Bin</small></p><p>${bin.item_count ? 'Empty the Recycle Bin to get the space back. Until then, you can put everything back from My Activity.' : ''}</p>` : '<p>Those files are in use or have changed since the scan.</p>',
      `${button('View log', 'data-do="log"')}<span></span>${bin.item_count ? button('Empty Recycle Bin…', 'data-do="empty"') : ''}${button('Done', 'data-do="results"', {main: true})}`);
  }

  const card = (title, text, actions, {art = '', extra = '', icon = ''} = {}) => `<article class="bento-card">${icon ? `<i class="bento-icon">${cmmIcon(icon, 24)}</i>` : ''}<div class="bento-copy"><h3>${title}</h3><p>${esc(text)}</p></div>${art ? `<div class="bento-art">${careArtwork(art)}</div>` : ''}${extra}<footer>${actions}</footer></article>`;

  function categoryCards(name, count){
    return inView(name).filter(c => found(c).length).sort((a, b) => size(found(b)) - size(found(a))).slice(0, count).map((c, i) =>
      card(`${amount(found(c))}<span>${esc(c.label)}</span>`, c.description, button('Review', `data-manage="${c.id}"`) + (chosen([c]).length ? button('Clean', `data-clean="${c.id}"`, {main: true}) : ''), i || name === 'protection' ? {icon: /history|recent|cookies/.test(c.id) ? 'activity' : name === 'clutter' && c.id !== 'removed_apps' ? 'clutter' : /browser|app|web|game/.test(c.id) ? 'applications' : 'clean'} : {art: name}));
  }

  function bento(name){
    const host = result.inventory, items = inView(name).flatMap(found), total = size(items);
    let head, lead = '', cards;
    if(name === 'cleanup'){
      head = total ? [`${bytes(total)} of junk found.`, 'Clean it in one go, or choose what stays.'] : ['Nothing to clean up.', VIEWS[name].empty];
      lead = total ? `<div class="bento-lead">${button('Review all junk', 'data-manage=""')}${closeButton(inView(name))}</div>` : '';
      cards = categoryCards(name, 4);
    } else if(name === 'clutter'){
      head = total ? [`You have ${plural(items.length, 'item')} to sort through.`, 'Nothing is selected until you choose it.'] : ['Nothing in the way.', VIEWS[name].empty];
      lead = total ? button('Review everything', 'data-manage=""') : '';
      cards = categoryCards(name, 4);
    } else if(name === 'protection'){
      const defender = host.defender || {}, allowed = host.permissions || {}, apps = key => new Set((allowed[key] || []).map(a => a.name)).size;
      const ages = [['Definitions updated', defender.definitions_age_days], ['Last quick scan', defender.quick_scan_age_days]].filter(([, days]) => days != null).map(([label, days]) => `${label} ${days ? plural(days, 'day') + ' ago' : 'today'}.`).join(' ');
      head = [defender.protected ? 'Your protection is on.' : defender.ok ? 'Your protection needs a look.' : 'Check your protection.', 'See what can use your camera, and clear your traces.'];
      lead = items.length ? button('Review all traces', 'data-manage=""') : '';
      cards = [card(esc(defender.summary || 'Defender status is unavailable'), ages || 'Another antivirus may be looking after this PC.', button('Windows Security', 'data-settings="windows_security"') + button('Quick scan', 'data-defender="quick_scan"', {key: 'quick_scan', main: true}), {art: name, extra: button('Update definitions', 'data-defender="update"', {key: 'update'})}),
        card('App permissions', 'Apps you have allowed to see, hear or find you.', '', {icon: 'settings', extra: `<div class="bento-facts">${[['webcam', 'Camera', 'camera'], ['microphone', 'Microphone', 'microphone'], ['location', 'Location', 'location']].map(([key, label, page]) => `<button type="button" data-settings="${page}"><b>${apps(key)}</b><small>${label}</small></button>`).join('')}</div>`}),
        ...categoryCards(name, 2)];
    } else if(name === 'performance'){
      head = ['Give your PC some breathing room.', 'Run a quick fix, or decide what starts with Windows.'];
      cards = [card(tasks ? `${tasks.length} quick fixes` : 'Quick fixes', 'Small repairs for memory, network and search. Each one says what it does first.', button('View all fixes', 'data-manage=""', {main: true}), {art: name}),
        card(host.startup_enabled == null ? 'Startup apps' : `${plural(host.startup_enabled, 'app')} start${host.startup_enabled === 1 ? 's' : ''} with Windows`, 'Fewer startup apps means a faster sign-in. Switching one off does not remove it.', button('Review', 'data-page-link="manage"'), {icon: 'manage'}),
        card('Windows tweaks', 'Trim background features and telemetry. Changes can be undone.', button('Review', 'data-page-link="optimizer"'), {icon: 'opt'})];
    } else {
      head = [host.apps == null ? 'Keep your apps in shape.' : `You have ${plural(host.apps, 'app')} installed.`, 'Update the ones you use, remove the ones you do not.'];
      cards = [card(updates === null ? 'App updates' : updates.length ? `${plural(updates.length, 'update')} available` : 'Everything is up to date', 'Checked with Windows Package Manager. This uses the internet.', updates?.length ? button('Review', 'data-manage=""', {main: true}) : button(updates === null ? 'Check for updates' : 'Check again', 'data-do="updates"', {key: 'updates', main: true}), {art: name}),
        card('Uninstall apps', 'Remove an app and the folders it leaves behind.', button('Review', 'data-page-link="manage"'), {icon: 'clean'}),
        card('Startup apps', 'Switch off what you do not need at sign-in.', button('Review', 'data-page-link="manage"'), {icon: 'manage'})];
    }
    return `<section class="bento-page"><header class="care-bar">${back('Start over', 'data-do="restart"')}<span>${VIEWS[name].title}</span></header><div class="bento-head"><h2 tabindex="-1">${esc(head[0])}<br>${esc(head[1])}</h2>${lead}</div>${cards.length ? `<div class="bento" data-count="${cards.length}">${cards.join('')}</div>` : `<div class="bento-empty">${careArtwork(name)}</div>`}</section>`;
  }

  function manager(name){
    const cats = inView(name), current = cats.find(c => c.id === active[name]) || cats[0];
    const shown = cats.filter(c => c.items.length || c === current);
    const side = [...new Set(shown.map(c => c.group))].map(group => `<div class="sc-group">${esc(group)}</div>${shown.filter(c => c.group === group).map(c => {
      const can = c.items.filter(pickable), on = can.filter(i => selected.has(i.id)).length;
      return `<div class="sc-cat${c === current ? ' active' : ''}"><input type="checkbox" aria-label="Select all in ${esc(c.label)}" data-cat="${c.id}" ${can.length ? '' : 'disabled'} ${on && on === can.length ? 'checked' : ''} ${on && on < can.length ? 'data-some' : ''}><button type="button" data-pick="${c.id}" ${c === current ? 'aria-current="true"' : ''}><span>${esc(c.label)}</span><small>${c.items.length ? amount(found(c)) : 'Nothing found'}</small></button></div>`;
    }).join('')}`).join('');
    const term = filter.trim().toLowerCase();
    const rows = current.items.filter(i => !term || (i.label + ' ' + i.path).toLowerCase().includes(term)).map(i => `<label class="sc-item${pickable(i) ? '' : ' keep'}"><input type="checkbox" data-item="${i.id}" ${selected.has(i.id) ? 'checked' : ''} ${pickable(i) ? '' : 'disabled'}><span class="sc-item-main"><b>${esc(i.label)}</b><small title="${esc(i.path)}">${esc(i.path)}</small>${i.detail ? `<small class="sc-item-detail">${esc(i.detail)}</small>` : ''}</span><span class="sc-item-size">${bytes(i.size_bytes)}${i.file_count > 1 ? `<small>${i.file_count.toLocaleString()} items</small>` : ''}</span>${current.keepable ? `<button type="button" class="sc-keep" data-keep="${i.id}" aria-label="Keep ${esc(i.label)} and never suggest it again" title="Never suggest this again">Keep</button>` : ''}</label>`).join('');
    const picked = chosen(cats);
    return `<div class="sc-manager"><aside class="sc-cats" aria-label="Categories">${side}</aside><section class="sc-items"><header><div><h3>${esc(current.label)}</h3><p>${esc(current.description)}</p>${current.error ? `<p class="small">${esc(current.error)}</p>` : ''}${closeButton([current])}</div>${current.id === 'old_windows' && current.items.length ? button('Open Storage settings', 'data-settings="temp_files"') : ''}${current.items.length > 8 ? `<input type="search" id="careFilter" aria-label="Filter by name or folder" placeholder="Filter" value="${esc(filter)}">` : ''}</header>
      <div class="sc-list">${rows || `<p class="small">${term ? 'No matches.' : VIEWS[name].empty}</p>`}${current.truncated ? '<p class="small">Showing the first 400 items.</p>' : ''}</div>
      </section></div><footer class="sc-footer"><span>${plural(picked.length, 'item')} selected</span>${round('Clean', 'data-do="run"', picked.length && busy !== 'close' ? '' : 'disabled')}<b>${bytes(size(picked))}</b></footer>`;
  }

  function manage(name){
    const body = name === 'performance' ? `<div class="sc-card">${(tasks || []).map(t => row(t.name, t.description, button('Run', `data-task="${esc(t.id)}"`, {key: t.id}))).join('') || '<p class="small">Loading…</p>'}</div>`
      : name === 'applications' ? `<div class="sc-card">${(updates || []).map(u => row(u.name, `${u.version} → ${u.available}`, button('Update', `data-update="${esc(u.id)}"`, {key: u.id}))).join('')}</div>` : manager(name);
    return `<section class="manage-page"><header class="care-bar">${back('Back', 'data-do="overview"')}<h2 tabindex="-1">${VIEWS[name].title}</h2></header>${body}</section>`;
  }

  // --- drawing ---------------------------------------------------------------------

  const WELCOME = ['Smart Care', 'A quick checkup that takes care of the essentials.', [['clean', 'Clear out junk', 'Temporary files, caches and old logs'], ['protection', 'Check your protection', 'Microsoft Defender and app permissions'], ['performance', 'Tune things up', 'Startup apps, updates and quick fixes']]];

  // Which screen belongs on the page now.
  function screenName(){
    const name = section();
    if(!name) return scanning || job || result ? 'board' : 'landing';
    if(scanning) return 'scan';
    if(!result) return 'landing';
    if(job) return job.groups.every(g => g.module === name) ? 'clean' : 'bento';
    if(finished && Object.keys(finished.moved).every(m => m === name)) return 'done';
    return managing === name ? 'manage' : 'bento';
  }

  function render(){
    const host = root();
    if(!host) return;
    const name = section(), screen = screenName(), page = name || 'care';
    document.body.dataset.rail = screen === 'landing' ? 'wide' : 'mini';
    const same = host.dataset.screen === screen && host.dataset.page === page;
    host.dataset.screen = screen; host.dataset.page = page;
    const note = document.querySelector('#careNote');
    if(screen === 'board'){
      if(!same){ host.innerHTML = board(); if(note) host.append(note); }
      paintBoard(host);
      return;
    }
    // Only the text and the ring change while a section works, so its animation keeps going.
    if(screen === 'scan' && same){
      put(host.querySelector('.solo-detail'), VIEWS[name].at || progress.detail || 'Starting');
      const stop = host.querySelector('.sc-round'); stop.style.setProperty('--p', percent()); stop.disabled = stopping;
      return;
    }
    if(screen === 'clean' && same){
      const left = job.groups.findIndex(g => !complete(g));
      host.querySelectorAll('.tile-list li').forEach((li, i) => { li.dataset.state = complete(job.groups[i]) ? 'done' : i === left ? 'now' : 'wait'; });
      return;
    }
    if(screen === 'landing' && same) return;
    if(name === 'performance' && screen !== 'landing') loadTasks();
    const scrolled = host.querySelector('.sc-list')?.scrollTop || 0;
    const focus = document.activeElement?.closest?.('#smartCare :is([data-item],[data-cat],[data-pick])');
    const focused = focus && ['item', 'cat', 'pick'].map(k => focus.dataset[k] && `[data-${k}="${focus.dataset[k]}"]`).find(Boolean);
    host.innerHTML = {
      landing: () => landingHtml(name || 'smart', ...(name ? LANDINGS[name] : WELCOME), round('Scan', 'data-do="scan"')),
      scan: () => sectionScan(name), clean: () => sectionClean(name), done: () => sectionDone(name), bento: () => bento(name), manage: () => manage(name),
    }[screen]();
    host.classList.toggle('settled', same); // Redrawing the same screen must not replay its entrance.
    if(note) host.append(note);
    host.querySelectorAll('[data-some]').forEach(box => { box.indeterminate = true; });
    const list = host.querySelector('.sc-list');
    if(list && same) list.scrollTop = scrolled;
    if(focused) host.querySelector(focused)?.focus({preventScroll: true});
  }

  // Moves between screens with one shared transition, then puts keyboard focus on the new heading.
  function swap(kind = 'zoom'){
    if(!root()) return;
    CareMotion.change(kind, render, () => { if(document.activeElement === document.body) root()?.querySelector('h2[tabindex]')?.focus({preventScroll: true}); });
  }

  function open(name){ navigatePage(VIEWS[name] ? name : 'care', true, true); }

  const DO = {
    scan, updates: checkUpdates, empty: confirmEmptyRecycleBin, log: showLog, hush: () => say(''),
    stop: () => { stopping = true; render(); rsApi('/api/care/cancel', {}).catch(error => say(error.message, true)); },
    results: () => { finished = null; if(section()) swap('back'); else render(); },
    restart: () => { result = finished = null; managing = ''; restarted = true; swap('back'); },
    overview: () => { managing = ''; swap('back'); },
    run: () => confirmClean((section() ? [section()] : ['cleanup', 'clutter']).flatMap(inView)),
  };
  document.addEventListener('click', event => {
    const target = event.target.closest?.('#smartCare button');
    if(!target) return;
    const d = target.dataset;
    if(d.do) DO[d.do]();
    else if(d.open){ finished = null; open(d.open); }
    else if(d.manage !== undefined){ managing = section(); filter = ''; if(d.manage) active[managing] = d.manage; swap(); }
    else if(d.close !== undefined) confirmClose(d.close ? result.categories.filter(c => c.id === d.close) : inView('cleanup'));
    else if(d.keep){ event.preventDefault(); keep(d.keep); }
    else if(d.clean) confirmClean(inView(section()).filter(c => c.id === d.clean));
    else if(d.pageLink) navigatePage(d.pageLink);
    else if(d.pick){
      active[section()] = d.pick; filter = ''; render();
      const list = root().querySelector('.sc-list'); list.scrollTop = 0;
      CareMotion.animate(list, [{opacity: 0, transform: 'translateY(8px)'}, {opacity: 1, transform: 'none'}], {duration: 260, easing: 'cubic-bezier(.22,1,.36,1)'});
    }
    else if(d.task) runTask(d.task);
    else if(d.update) act(d.update, '/api/care/app-update', {id: d.update});
    else if(d.defender) act(d.defender, '/api/care/defender', {action: d.defender});
    else if(d.settings) act('settings', '/api/care/settings', {page: d.settings});
  });
  document.addEventListener('change', event => {
    const d = event.target.closest?.('#smartCare') ? event.target.dataset : {};
    const items = d.item ? [{id: d.item}] : d.cat ? inView(section()).find(c => c.id === d.cat).items.filter(pickable) : [];
    items.forEach(i => event.target.checked ? selected.add(i.id) : selected.delete(i.id));
    if(items.length) render();
  });
  document.addEventListener('input', event => {
    if(event.target.id !== 'careFilter') return;
    filter = event.target.value; render();
    const box = document.querySelector('#careFilter');
    box?.focus(); box?.setSelectionRange(filter.length, filter.length);
  });
  return {html, init, scan, open, sections: ORDER};
})();
