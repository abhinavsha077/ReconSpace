/* Apps & Startup: choose what starts with Windows, and uninstall apps. */
const AppsStartup = (() => {
  let tab = 'startup', filter = '';
  const data = {startup: null, apps: null};
  const root = () => document.querySelector('#appsStartup');
  const list = () => document.querySelector('#appsStartupList');

  function html(){
    return `<div id="appsStartup" class="quick-clean">
      <div class="manage-bar">
        <div class="manage-tabs" role="tablist">
          <button type="button" role="tab" class="secondary" data-manage="startup">Startup</button>
          <button type="button" role="tab" class="secondary" data-manage="apps">Installed apps</button>
        </div>
        <span class="quick-note" id="appsStartupNote" aria-live="polite"></span>
        <input type="search" id="appsStartupFilter" placeholder="Find an app" aria-label="Find an app">
      </div>
      <div class="quick-list manage-list" id="appsStartupList" role="tabpanel"></div>
    </div>`;
  }

  function init(){
    root().querySelectorAll('[data-manage]').forEach(button => button.onclick = () => show(button.dataset.manage));
    const box = document.querySelector('#appsStartupFilter');
    box.value = filter;
    box.oninput = () => { filter = box.value; render(); };
    show(tab);
  }

  function show(name){
    tab = name;
    root().querySelectorAll('[data-manage]').forEach(button => {
      button.classList.toggle('active', button.dataset.manage === name);
      button.setAttribute('aria-selected', button.dataset.manage === name);
    });
    render();
    load(name);
  }

  async function load(name){
    try { data[name] = await rsApi(name === 'startup' ? '/api/startup' : '/api/apps'); }
    catch(error){
      if(list() && tab === name) list().innerHTML = `<p class="quick-status">${esc(error.message)} <button type="button" class="secondary" onclick="AppsStartup.reload()">Try again</button></p>`;
      return;
    }
    if(tab === name) render();
  }

  const matches = item => `${item.name} ${item.publisher || ''} ${item.entry || ''}`.toLowerCase().includes(filter.trim().toLowerCase());

  function startupRow(item){
    const notes = [item.locked_reason, item.missing ? 'Program is missing' : '', item.needs_admin && !item.locked_reason ? 'Needs administrator' : ''].filter(Boolean);
    return `<label class="quick-row manage-row">
      <input type="checkbox" role="switch" data-startup="${esc(item.id)}" ${item.enabled ? 'checked' : ''} ${item.locked_reason || item.needs_admin ? 'disabled' : ''}>
      <span class="quick-copy"><b>${esc(item.name)}</b><small title="${esc(item.command)}">${esc(item.command || `${item.source} · ${item.entry}`)}</small></span>
      <span class="quick-note">${esc(notes.join(' · '))}</span>
      <span class="manage-state">${item.enabled ? 'Starts' : 'Off'}</span>
    </label>`;
  }

  function appRow(app){
    const notes = [app.locked_reason, app.note, app.preinstalled ? 'Came with Windows' : ''].filter(Boolean);
    return `<div class="quick-row manage-row app">
      <span class="quick-copy"><b>${esc(app.name)}</b><small>${esc([app.publisher, app.version].filter(Boolean).join(' · ') || 'Microsoft Store app')}</small></span>
      <span class="quick-note">${esc(notes.join(' · '))}</span>
      <span class="quick-size">${app.size_bytes ? bytes(app.size_bytes) : '—'}</span>
      <button type="button" class="secondary" data-remove="${esc(app.id)}" aria-label="Uninstall ${esc(app.name)}" ${app.locked_reason ? 'disabled' : ''}>Uninstall</button>
    </div>`;
  }

  function render(){
    if(!list()) return;
    const found = data[tab];
    const note = document.querySelector('#appsStartupNote');
    if(!found){ note.textContent = ''; list().innerHTML = '<p class="quick-status">Loading…</p>'; return; }
    const items = found.items.filter(matches);
    if(tab === 'startup'){
      const on = found.items.filter(i => i.enabled).length;
      note.innerHTML = `${on} of ${found.items.length} start with Windows${found.items.some(i => i.needs_admin) ? ' · <button type="button" class="link-button" onclick="restartAsAdmin()">Restart as administrator</button> to change the rest' : ''}`;
    } else note.textContent = `${found.items.length} apps`;
    list().innerHTML = items.map(tab === 'startup' ? startupRow : appRow).join('') || `<p class="quick-status">${filter ? 'No match.' : 'Nothing here.'}</p>`;
    list().querySelectorAll('[data-startup]').forEach(box => box.onchange = () => toggle(box));
    list().querySelectorAll('[data-remove]').forEach(button => button.onclick = () => confirmUninstall(button.dataset.remove));
  }

  async function toggle(box){
    box.disabled = true;
    try { await rsApi('/api/startup/toggle', {id: box.dataset.startup, enabled: box.checked}); }
    catch(error){ rsMessage('That item was not changed', error.message); }
    load('startup');
  }

  function confirmUninstall(id){
    const app = data.apps.items.find(a => a.id === id);
    const store = app.kind === 'store';
    rsDialog(`<h2>Uninstall ${esc(app.name)}?</h2>
<p>${store ? 'This removes the app and its saved data for your account. You can install it again from the Microsoft Store.' : "This opens the app's own uninstaller. Some remove the app straight away without asking again."}</p>
${app.note ? `<p><b>${esc(app.note)}</b></p>` : ''}
<div class="flow-dialog-actions"><button type="button" class="secondary" onclick="rsCloseDialog()">Cancel</button><button type="button" class="dangerish" id="uninstallButton" onclick="AppsStartup.uninstall('${esc(id)}')">Uninstall</button></div>`);
  }

  async function uninstall(id){
    const button = document.querySelector('#uninstallButton');
    button.disabled = true;
    button.textContent = 'Uninstalling…';
    try {
      const result = await rsApi('/api/apps/uninstall', {id, confirm: true});
      if(result.finished) rsMessage('App removed', result.message);
      else rsDialog(`<h2>Uninstalling ${esc(result.name)}</h2><p>${esc(result.message)} When it has finished, check for files it left behind.</p>
<div class="flow-dialog-actions"><button type="button" class="secondary" onclick="AppsStartup.reload(true)">Close</button><button type="button" class="primary" onclick="AppsStartup.leftovers('${esc(id)}')">Check for leftovers</button></div>`);
    } catch(error){ rsMessage('The app was not removed', error.message); }
    load('apps');
  }

  async function leftovers(id){
    let found;
    try { found = await rsApi('/api/apps/leftovers', {id}); }
    catch(error){ rsMessage('Could not check for leftovers', error.message); return; }
    if(found.installed){
      rsDialog(`<h2>${esc(found.name)} is still installed</h2><p>Finish its uninstaller, then check again.</p>
<div class="flow-dialog-actions"><button type="button" class="secondary" onclick="AppsStartup.reload(true)">Close</button><button type="button" class="primary" onclick="AppsStartup.leftovers('${esc(id)}')">Check again</button></div>`);
      return;
    }
    load('apps');
    if(!found.folders.length){ rsMessage(`${found.name} is gone`, 'It left no folders behind.'); return; }
    rsDialog(`<h2>${esc(found.name)} left ${bytes(found.folders.reduce((sum, f) => sum + f.size_bytes, 0))} behind</h2>
<p>These folders can hold its settings and saved data. They move to the Recycle Bin, so you can restore them.</p>
<div class="flow-clean-preview">${found.folders.map(f => `<div class="flow-clean-path"><span>${bytes(f.size_bytes)}</span><code>${esc(f.path)}</code></div>`).join('')}</div>
<div class="flow-dialog-actions"><button type="button" class="secondary" onclick="rsCloseDialog()">Keep them</button><button type="button" class="primary" onclick="AppsStartup.cleanLeftovers('${esc(id)}')">Move to Recycle Bin</button></div>`);
  }

  async function cleanLeftovers(id){
    try {
      const result = await rsApi('/api/apps/leftovers/clean', {id, confirm: true});
      const skipped = result.actions.filter(a => a.status !== 'SUCCESS_RECYCLED');
      rsMessage(`${bytes(result.moved_bytes)} moved to the Recycle Bin`, skipped.length ? `${skipped.length} could not be moved: ${skipped[0].detail}` : 'Empty the Recycle Bin to get the space back.');
    } catch(error){ rsMessage('The leftovers were not moved', error.message); }
  }

  function reload(close){
    if(close) rsCloseDialog();
    load(tab);
  }
  return {html, init, reload, uninstall, leftovers, cleanLeftovers};
})();

/* What ReconSpace has done on this PC. */
async function showHistory(){
  let found;
  try { found = await rsApi('/api/history'); }
  catch(error){ rsMessage('Could not open the history', error.message); return; }
  const rows = found.entries.map(e => `<div class="flow-clean-path"><span>${esc(new Date(e.time * 1000).toLocaleString())}${e.freed_bytes ? ` · ${bytes(e.freed_bytes)} freed` : e.moved_bytes ? ` · ${bytes(e.moved_bytes)} to Recycle Bin` : ''}</span><code>${esc(e.title)}</code></div>`).join('');
  rsDialog(`<h2>History</h2><p>${!found.entries.length ? 'Nothing has been cleaned or changed yet.' : found.freed_bytes ? `${bytes(found.freed_bytes)} freed in total.` : 'No space freed yet. That happens when you empty the Recycle Bin.'}</p>
${rows ? `<div class="flow-clean-preview">${rows}</div>` : ''}<div class="flow-dialog-actions"><button type="button" onclick="rsCloseDialog()">Close</button></div>`);
}
