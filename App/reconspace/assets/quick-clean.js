/* Quick Clean: pick disposable folders, move them to the Recycle Bin, then empty it. */
async function rsApi(path, body){
  const options = {cache: 'no-store', credentials: 'omit', headers: {'X-ReconSpace-Token': token}};
  if(body !== undefined){
    options.method = 'POST';
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  let response;
  try { response = await fetch(path, options); }
  catch(error){ throw new Error('Cannot reach ReconSpace. Check that its window is still open.'); }
  const data = await response.json().catch(() => ({}));
  if(!response.ok && response.status === 403) throw new Error('This session has expired. Close the page and start ReconSpace again.');
  if(data.ok === false || data.success === false || !response.ok) throw new Error(data.error || data.message || `Request failed (${response.status}).`);
  return data;
}

function rsDialog(html){
  const dialog = document.querySelector('#flowDialog');
  if(dialog.open) dialog.close();
  dialog.innerHTML = html;
  dialog.showModal();
  return dialog;
}
const rsCloseDialog = () => document.querySelector('#flowDialog').close();

async function openRecycleBin(){
  try { await rsApi('/api/action/open-recycle-bin', {}); }
  catch(error){ rsMessage('Could not open the Recycle Bin', error.message); }
}

function rsMessage(title, text){
  rsDialog(`<h2>${esc(title)}</h2><p>${esc(text)}</p><div class="flow-dialog-actions"><button type="button" onclick="rsCloseDialog()">Close</button></div>`);
}

async function confirmEmptyRecycleBin(){
  let bin;
  try { bin = (await rsApi('/api/recycle-bin')).recycle_bin; }
  catch(error){ rsMessage('Could not check the Recycle Bin', error.message); return; }
  if(!bin.item_count){ rsMessage('The Recycle Bin is empty', 'There is nothing to remove.'); return; }
  rsDialog(`<h2>Permanently delete ${bin.item_count.toLocaleString()} item${bin.item_count === 1 ? '' : 's'}?</h2>
<p>This frees <b>${bytes(bin.size_bytes)}</b> on your drives.</p>
<div class="flow-clean-alert"><b>This cannot be undone.</b> It removes everything in the Recycle Bin on every drive, including files you put there yourself.</div>
<div class="flow-dialog-actions">
  <button type="button" class="secondary" onclick="openRecycleBin()">Look inside first</button>
  <button type="button" class="secondary" onclick="rsCloseDialog()">Cancel</button>
  <button type="button" class="dangerish" id="emptyBinButton" onclick="emptyRecycleBinNow()">Delete permanently</button>
</div>`);
}

async function emptyRecycleBinNow(){
  const button = document.querySelector('#emptyBinButton');
  button.disabled = true;
  button.textContent = 'Deleting…';
  try {
    const result = await rsApi('/api/recycle-bin/empty', {confirm: true});
    rsMessage(result.freed_bytes ? `${bytes(result.freed_bytes)} freed` : 'Done', result.message);
    if(currentPage === 'quick') QuickClean.load();
  } catch(error){ rsMessage('The Recycle Bin was not emptied', error.message); }
}

async function restartAsAdmin(){
  try { rsMessage('Opening as administrator', (await rsApi('/api/system/restart-admin', {})).message); }
  catch(error){ rsMessage('Still running as a standard user', error.message); }
}

const QuickClean = (() => {
  let data = null, busy = false, loading = false;
  const selected = new Set();
  const total = () => data.items.filter(i => selected.has(i.id)).reduce((sum, i) => sum + i.size_bytes, 0);

  function html(){
    return '<div id="quickClean" class="quick-clean"><p class="quick-status">Measuring temporary files and caches…</p></div>';
  }
  const root = () => document.querySelector('#quickClean');

  async function load(){
    if(loading) return;
    loading = true;
    try {
      const seen = new Set();
      selected.clear();
      do {
        data = await rsApi('/api/quick-clean' + (seen.size ? `?job=${data.job}` : ''));
        // Tick each suggestion once, so a box cleared while measuring stays cleared.
        data.items.filter(i => !seen.has(i.id)).forEach(i => { if(i.available && i.recommended) selected.add(i.id); });
        data.items.forEach(i => seen.add(i.id));
        const known = new Set(data.items.map(i => i.id));
        [...selected].forEach(id => { if(!known.has(id)) selected.delete(id); });
        if(currentPage !== 'quick') break;
        render();
      } while(data.measuring && seen.size);
    } catch(error){
      if(root()) root().innerHTML = `<div class="quick-status error">${esc(error.message)} <button type="button" class="secondary" onclick="QuickClean.load()">Try again</button></div>`;
    } finally { loading = false; }
  }

  function state(item){
    if(item.close_first.length) return `Close ${item.close_first.map(n => n.replace(/\.exe$/, '')).join(', ')} first`;
    if(!item.available) return 'Needs administrator';
    return '';
  }

  function render(){
    if(!root() || !data) return;
    const rows = data.items.map(item => {
      const note = state(item);
      return `<label class="quick-row${item.available ? '' : ' unavailable'}">
        <input type="checkbox" data-quick="${esc(item.id)}" ${selected.has(item.id) ? 'checked' : ''} ${item.available && !busy ? '' : 'disabled'}>
        <span class="quick-copy"><b>${esc(item.title)}</b><small>${esc(item.description)}</small></span>
        <span class="quick-note">${esc(note)}</span>
        <span class="quick-size">${item.measuring ? 'measuring…' : item.size_bytes ? bytes(item.size_bytes) : '—'}</span>
      </label>`;
    }).join('');
    const drives = data.drives.map(d => {
      const used = Math.round((1 - d.free_bytes / d.total_bytes) * 100);
      return `<div class="quick-drive${used >= 95 ? ' full' : ''}"><span><b>${esc(d.drive)}</b> ${bytes(d.free_bytes)} free</span><i><em style="width:${used}%"></em></i></div>`;
    }).join('');
    const locked = data.items.some(i => i.needs_admin) && !data.is_admin;
    const scrolled = root().querySelector('.quick-list')?.scrollTop || 0;
    const focused = document.activeElement?.dataset?.quick;
    root().innerHTML = `<div class="quick-drives">${drives}</div>
      <div class="quick-list">${rows || '<p class="quick-status">Nothing worth cleaning right now.</p>'}</div>
      <div class="quick-actions">
        <div><b id="quickTotal"></b><small>Goes to the Recycle Bin. Space is freed when you empty it.</small></div>
        <span>
          ${locked ? '<button type="button" class="secondary" onclick="restartAsAdmin()">Restart as administrator</button>' : ''}
          <button type="button" class="secondary" onclick="navigatePage('activity')">History</button>
          <button type="button" class="secondary" onclick="confirmEmptyRecycleBin()">Empty Recycle Bin${data.recycle_bin.item_count ? ` (${bytes(data.recycle_bin.size_bytes)})` : ''}</button>
          <button type="button" class="primary" id="quickRun" onclick="QuickClean.confirm()">Clean selected</button>
        </span>
      </div>`;
    root().querySelectorAll('[data-quick]').forEach(box => box.onchange = () => {
      box.checked ? selected.add(box.dataset.quick) : selected.delete(box.dataset.quick);
      updateTotal();
    });
    root().querySelector('.quick-list').scrollTop = scrolled;
    if(focused) root().querySelector(`[data-quick="${focused}"]`)?.focus();
    updateTotal();
  }

  function updateTotal(){
    document.querySelector('#quickTotal').textContent = `${bytes(total())} selected`;
    document.querySelector('#quickRun').disabled = busy || !selected.size;
  }

  function confirm(){
    const items = data.items.filter(i => selected.has(i.id));
    if(!items.length) return;
    rsDialog(`<h2>Clean ${bytes(total())}?</h2>
<p>These move to the Recycle Bin, where you can restore them until you empty it.</p>
<div class="flow-clean-preview">${items.map(i => `<div class="flow-clean-path"><span>${esc(i.title)} · ${bytes(i.size_bytes)}</span><code>${esc(i.paths[0])}${i.paths.length > 1 ? ` and ${i.paths.length - 1} more` : ''}</code></div>`).join('')}</div>
<div class="flow-dialog-actions"><button type="button" class="secondary" onclick="rsCloseDialog()">Cancel</button><button type="button" class="primary" onclick="QuickClean.run()">Clean</button></div>`);
  }

  async function run(){
    rsCloseDialog();
    busy = true;
    render();
    document.querySelector('#quickRun').textContent = 'Cleaning…';
    try {
      const result = await rsApi('/api/quick-clean/run', {ids: [...selected], confirm: true});
      const skipped = result.actions.filter(a => a.status !== 'SUCCESS_RECYCLED');
      busy = false;
      rsDialog(`<h2>${bytes(result.moved_bytes)} moved to the Recycle Bin</h2>
${result.moved_bytes ? '<p>Empty the Recycle Bin to get the space back on your drive.</p>' : ''}
${skipped.length ? `<div class="flow-clean-preview">${skipped.map(a => `<div class="flow-clean-path"><span>${esc(a.title)}</span><code>${esc(a.detail)}</code></div>`).join('')}</div>` : ''}
<div class="flow-dialog-actions"><button type="button" class="secondary" onclick="rsCloseDialog()">Keep for now</button>${result.recycle_bin.item_count ? '<button type="button" class="primary" onclick="confirmEmptyRecycleBin()">Empty Recycle Bin…</button>' : ''}</div>`);
    } catch(error){
      busy = false;
      rsMessage('Cleaning stopped', error.message);
    }
    load();
  }

  function init(){
    if(data) render();
    load();
  }
  return {html, init, load, confirm, run};
})();
