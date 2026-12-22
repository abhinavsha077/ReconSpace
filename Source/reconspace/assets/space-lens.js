/* Bounded report evidence, interactive hierarchical disk tree. */
let lensRoot='', lensTrail=[], lensRows=[], lensSelected=0;
const lensPath=path=>String(path||'').replaceAll('\\','/').replace(/\/+$/,'').toLowerCase();

function lensChildren(path){
  const parent=lensPath(path), unique=new Map();
  for(const row of REPORT?.top_directories||[]){
    if(typeof row.path!=='string')continue;
    const key=lensPath(row.path), size=Number(row.size_bytes);
    if(key!==parent&&key.startsWith(parent+'/')&&Number.isFinite(size)&&size>=0)unique.set(key,row);
  }
  const rows=[...unique.values()];
  return rows.filter(row=>{let key=lensPath(row.path);while(key.includes('/')){key=key.slice(0,key.lastIndexOf('/'));if(unique.has(key))return false;}return true;}).sort((a,b)=>b.size_bytes-a.size_bytes);
}

function spaceLens(){
  const root=String(REPORT?.stats?.root||'');
  if(root!==lensRoot){lensRoot=root;lensTrail=[root];lensSelected=0;}
  lensRows=lensChildren(lensTrail.at(-1)).slice(0,12);
  lensSelected=Math.min(lensSelected,Math.max(0,lensRows.length-1));
  const largest=Math.max(1,...lensRows.map(row=>row.size_bytes));
  const totalVisible=lensRows.reduce((sum,r)=>sum+r.size_bytes,0);
  const currentPath=lensTrail.at(-1);

  return `<section class="space-lens">
    <div class="lens-heading">
      <div>
        <span class="smart-eyebrow">Explore your storage</span>
        <h3>Interactive Visual Disk Tree</h3>
      </div>
      <div style="display:flex;gap:8px">
        <button class="secondary" onclick="switchTab('dirs')">All folder evidence →</button>
      </div>
    </div>
    
    <nav class="lens-crumbs" aria-label="Folder trail">
      ${lensTrail.map((path,index)=>`<button class="secondary lens-crumb-btn" onclick="lensBack(${index})">📁 ${esc(path.split(/[\\/]/).filter(Boolean).at(-1)||path||'Scan root')}</button>`).join('<span class="lens-crumb-sep">›</span>')}
    </nav>

    <div class="lens-summary-bar">
      <span>Current directory: <code>${esc(currentPath)}</code></span>
      <span>${lensRows.length} subfolders · ${bytes(totalVisible)}</span>
    </div>

    <div class="lens-layout">
      <div class="lens-tree-container">
        ${lensRows.map((row,index)=>{
          const percent = largest > 0 ? (row.size_bytes / largest) * 100 : 0;
          const folderName = row.path.split(/[\\/]/).filter(Boolean).at(-1) || row.path;
          const hasChildren = lensChildren(row.path).length > 0;
          return `
          <div class="lens-tree-row ${index===lensSelected?'is-selected':''}" data-lens-index="${index}" tabindex="0">
            <div class="lens-row-head">
              <span class="lens-folder-icon">${hasChildren?'📁':'📄'}</span>
              <span class="lens-folder-name" title="${esc(row.path)}">${esc(folderName)}</span>
              <span class="lens-folder-size">${bytes(row.size_bytes)}</span>
            </div>
            <div class="lens-meter-wrap">
              <div class="lens-meter-bar" style="width:${Math.max(2, percent)}%"></div>
              <span class="lens-meter-pct">${percent.toFixed(1)}%</span>
            </div>
            <div class="lens-folder-actions">
              ${hasChildren ? `<button type="button" class="secondary lens-action-btn" onclick="event.stopPropagation(); lensDrill(${index})">Drill Down ›</button>` : ''}
              <button type="button" class="secondary lens-action-btn" onclick="event.stopPropagation(); CareFlow.openModule('clutter')">Inspect</button>
            </div>
          </div>`;
        }).join('') || '<div class="lens-empty-tree"><p>No retained child folder evidence for this location.</p></div>'}
      </div>

      <div class="lens-detail-panel">
        <span class="smart-eyebrow">Folder Details</span>
        <h4 id="lensSelectedName" style="margin:6px 0 10px">${lensRows[lensSelected] ? esc(lensRows[lensSelected].path.split(/[\\/]/).filter(Boolean).at(-1) || lensRows[lensSelected].path) : 'None selected'}</h4>
        <p id="lensSelectedPath" class="pathcell">${lensRows[lensSelected] ? esc(lensRows[lensSelected].path) : ''}</p>
        <div class="lens-detail-stats" style="margin:12px 0">
          <div><small>Recorded Size</small><b id="lensSelectedSize">${lensRows[lensSelected] ? bytes(lensRows[lensSelected].size_bytes) : '-'}</b></div>
          <div><small>Subfolders</small><b id="lensSelectedSubCount">${lensRows[lensSelected] ? lensChildren(lensRows[lensSelected].path).length : 0}</b></div>
        </div>
        <button class="primary" id="lensExplore" style="width:100%;margin-top:10px" onclick="lensExplore()">${lensRows[lensSelected] && lensChildren(lensRows[lensSelected].path).length ? 'Explore Child Folders →' : 'View in Folders Table'}</button>
      </div>
    </div>
    <p class="small lens-disclosure">Proportional visual bars display relative storage allocation among detected directories. Click any folder row to select, or use Drill Down to traverse the hierarchy.</p>
  </section>`;
}

function lensDrill(index){
  lensSelected = index;
  lensExplore();
}

function lensSelect(index){
  if(!lensRows[index])return;
  lensSelected=index;
  document.querySelectorAll('[data-lens-index]').forEach(el=>{
    const selected=Number(el.dataset.lensIndex)===index;
    el.classList.toggle('is-selected',selected);
    el.setAttribute('aria-pressed',String(selected));
  });
  const row = lensRows[index];
  const name = row.path.split(/[\\/]/).filter(Boolean).at(-1) || row.path;
  const childCount = lensChildren(row.path).length;
  const nameEl = document.querySelector('#lensSelectedName');
  if(nameEl) nameEl.textContent = name;
  const pathEl = document.querySelector('#lensSelectedPath');
  if(pathEl) pathEl.textContent = row.path;
  const sizeEl = document.querySelector('#lensSelectedSize');
  if(sizeEl) sizeEl.textContent = bytes(row.size_bytes);
  const countEl = document.querySelector('#lensSelectedSubCount');
  if(countEl) countEl.textContent = childCount;
  const expBtn = document.querySelector('#lensExplore');
  if(expBtn) {
    expBtn.textContent = childCount ? 'Explore Child Folders →' : 'View in Folders Table';
    expBtn.disabled = false;
  }
}

function bindSpaceLens(){
  document.querySelectorAll('[data-lens-index]').forEach(el=>{
    const select=()=>lensSelect(Number(el.dataset.lensIndex));
    el.addEventListener('pointerenter',select);
    el.addEventListener('focus',select);
    el.addEventListener('click',select);
    el.addEventListener('keydown',event=>{
      if(['Enter',' '].includes(event.key)){
        event.preventDefault();
        select();
      }
    });
  });
  if(lensRows.length) lensSelect(lensSelected);
  else {
    const expBtn = document.querySelector('#lensExplore');
    if(expBtn) expBtn.disabled = true;
  }
}

function lensExplore(){
  const row=lensRows[lensSelected];if(!row)return;
  if(!lensChildren(row.path).length){switchTab('dirs');return;}
  lensTrail.push(row.path);lensSelected=0;render();
  CareMotion.animate(document.querySelector('.lens-tree-container'),[{opacity:.1,transform:'scale(.96)'},{opacity:1,transform:'scale(1)'}],{duration:350,easing:'cubic-bezier(.22,1,.36,1)'});
}

function lensBack(index){
  if(index<0||index>=lensTrail.length)return;
  lensTrail=lensTrail.slice(0,index+1);lensSelected=0;render();
  CareMotion.animate(document.querySelector('.lens-tree-container'),[{opacity:.2,transform:'scale(1.02)'},{opacity:1,transform:'scale(1)'}],{duration:300,easing:'ease-out'});
}
