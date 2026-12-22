/* Smart Care: fast targeted scan, review and real cleanup.
   The browser only ever sends item ids; the local server re-checks every id
   against its own list of known junk locations before touching anything. */
const SmartCare=(()=>{
  const MODULE_INFO={
    cleanup:{title:'Cleanup',icon:'clean',empty:'No junk found in the usual places.'},
    protection:{title:'Protection',icon:'protection',empty:'Nothing to clear for privacy.'},
    performance:{title:'Performance',icon:'performance',empty:''},
    applications:{title:'Applications',icon:'applications',empty:''},
    clutter:{title:'My Clutter',icon:'clutter',empty:'No large, old or duplicate files found in your user folders.'}
  };
  let result=null,running=false,cleaning=false,progress=null,error='',lastClean=null,pollTimer=null;
  const selected=new Set(),done=new Set();
  const view={cleanup:null,protection:null,clutter:null,query:'',appQuery:'',appSort:'size'};
  let updates=null,updatesBusy=false,startupItems=null,notice='';
  const q=s=>document.querySelector(s);
  const fmt=n=>typeof bytes==='function'?bytes(n):String(n);
  const e=v=>typeof esc==='function'?esc(v):String(v??'');
  const icon=(name,size=18)=>`<svg viewBox="0 0 24 24" width="${size}" height="${size}" aria-hidden="true"><use href="#cmm-ico-${name}"/></svg>`;

  async function api(path,body){
    let r;
    try{
      r=await fetch(path,{method:body===undefined?'GET':'POST',cache:'no-store',credentials:'omit',
        headers:{'Content-Type':'application/json','X-ReconSpace-Token':token},body:body===undefined?undefined:JSON.stringify(body)});
    }catch(err){return {ok:false,error:'ReconSpace is not responding. Is the app still running?'}}
    const text=await r.text();let data;
    try{data=text?JSON.parse(text):{}}catch{data={ok:false,error:text||('Request failed ('+r.status+')')}}
    if(!r.ok&&data&&data.ok===undefined)data.ok=false;
    if(!r.ok&&!data.error)data.error='Request failed ('+r.status+')';
    return data;
  }

  const categories=module=>(result?.categories||[]).filter(c=>c.module===module);
  const liveItems=cat=>(cat.items||[]).filter(it=>!done.has(it.id));
  const actionable=it=>it.action!=='manual'&&!it.keep;
  function selectedIn(cats){let n=0,b=0;for(const c of cats)for(const it of liveItems(c))if(selected.has(it.id)){n++;b+=it.size_bytes||0}return {n,b};}
  function foundIn(cats){let b=0;for(const c of cats)for(const it of liveItems(c))if(!it.keep)b+=it.size_bytes||0;return b;}

  function applyResult(data){
    result=data;selected.clear();done.clear();lastClean=null;updates=null;notice='';
    startupItems=(data.inventory?.startup?.items)||null;
    for(const c of data.categories||[])for(const it of c.items||[])if(it.selected&&actionable(it))selected.add(it.id);
    for(const m of ['cleanup','protection','clutter']){const first=categories(m).find(c=>liveItems(c).length)||categories(m)[0];view[m]=first?first.id:null;}
  }

  async function scan(){
    if(running)return;
    error='';notice='';running=true;progress={detail:'Starting…',done:0,total:1};render();
    const res=await api('/api/care/scan',{});
    if(!res.ok){running=false;error=res.error||'Smart Scan could not start.';render();return;}
    poll();
  }
  async function poll(){
    clearTimeout(pollTimer);
    const s=await api('/api/care/status');
    progress=s.progress||progress;
    if(s.running){render(true);pollTimer=setTimeout(poll,350);return;}
    running=false;
    if(s.error){error=s.error;render();return;}
    if(s.progress?.phase==='cancelled'){notice='Smart Scan stopped.';render();return;}
    const data=await api('/api/care/result');
    if(data.error&&!data.categories){error=data.error;render();return;}
    applyResult(data);render();
  }
  async function cancel(){await api('/api/care/cancel',{});}

  function toggle(id,on){if(on)selected.add(id);else selected.delete(id);render(true);}
  function toggleCategory(cid,on){const c=(result?.categories||[]).find(x=>x.id===cid);if(!c)return;for(const it of liveItems(c))if(actionable(it)){if(on)selected.add(it.id);else selected.delete(it.id);}render(true);}
  function smartSelect(module){for(const c of categories(module))for(const it of liveItems(c)){if(it.selected&&actionable(it))selected.add(it.id);else selected.delete(it.id);}render(true);}
  function toggleModule(module,on){for(const c of categories(module))for(const it of liveItems(c)){if(!actionable(it))continue;if(on&&c.preselect&&it.selected)selected.add(it.id);if(!on)selected.delete(it.id);}render(true);}
  function pick(module,cid){view[module]=cid;view.query='';render();}

  function dialog(html){
    let d=q('#scDialog');
    if(!d){d=document.createElement('dialog');d.id='scDialog';d.className='sc-dialog';document.body.appendChild(d);}
    d.innerHTML=html;
    if(typeof d.showModal==='function'&&!d.open)d.showModal();
    return d;
  }
  function closeDialog(){const d=q('#scDialog');if(d&&d.open)d.close();}

  function confirmClean(module){
    const mods=module?[module]:['cleanup','clutter'];
    const ids=[];let junk=0,mine=0,n=0;
    for(const m of mods)for(const c of categories(m))for(const it of liveItems(c))if(selected.has(it.id)&&actionable(it)){ids.push(it.id);n++;if(it.action==='recycle')mine+=it.size_bytes||0;else junk+=it.size_bytes||0;}
    if(!ids.length){notice='Select something to clean first.';render(true);return;}
    const lines=[];
    if(junk)lines.push(`<li><b>${fmt(junk)}</b> of caches, temporary files and logs will be deleted for good. Apps rebuild them when needed.</li>`);
    if(mine)lines.push(`<li><b>${fmt(mine)}</b> of your own files will go to the Recycle Bin, so you can still restore them.</li>`);
    lines.push('<li>Files that are open or in use are skipped automatically.</li>');
    dialog(`<form method="dialog" class="sc-dialog-body"><h3>Clean ${n.toLocaleString()} item${n===1?'':'s'}?</h3><ul>${lines.join('')}</ul><div class="sc-dialog-actions"><button type="button" class="secondary" onclick="SmartCare.closeDialog()">Cancel</button><button type="button" class="sc-primary" onclick="SmartCare.runClean(${e(JSON.stringify(ids))})">Clean now</button></div></form>`);
  }
  async function runClean(ids){
    closeDialog();if(cleaning||!result)return;
    cleaning=true;notice='';render(true);
    const res=await api('/api/care/clean',{scan_id:result.scan_id,item_ids:ids});
    cleaning=false;
    if(!res.ok){error=res.error||'Cleanup failed.';render();return;}
    lastClean=res;
    for(const row of res.items||[]){if(['done','recycled'].includes(row.status)&&!(row.skipped_files>0&&!row.deleted_files)){done.add(row.id);selected.delete(row.id);}}
    if(result){result.summary=result.summary||{};}
    render();
  }

  async function startup(id,enabled){
    const res=await api('/api/care/startup',{id,enabled});
    if(res.ok){const row=(startupItems||[]).find(x=>x.id===id);if(row)row.enabled=enabled;notice=res.message||'';}
    else notice=res.error||'Could not change this startup item.';
    render(true);
  }
  async function hostAction(path,body,confirmText){
    if(confirmText){
      dialog(`<div class="sc-dialog-body"><h3>${e(confirmText.title)}</h3><p>${e(confirmText.body)}</p><div class="sc-dialog-actions"><button type="button" class="secondary" onclick="SmartCare.closeDialog()">Cancel</button><button type="button" class="sc-primary" id="scConfirmGo">${e(confirmText.go)}</button></div></div>`);
      q('#scConfirmGo').onclick=()=>{closeDialog();hostAction(path,body,null);};
      return;
    }
    notice='Working…';render(true);
    const res=await api(path,body);
    notice=res.ok?(res.message||'Done.'):(res.error||'That did not work.');
    render(true);
  }
  function maintenance(id,label,admin){hostAction('/api/care/maintenance',{id},admin?{title:label,body:'Windows will ask for administrator permission and show the task in its own window.',go:'Run task'}:null);}
  function defender(action){hostAction('/api/care/defender',{action});}
  function settings(page){hostAction('/api/care/settings',{page});}
  function uninstall(id,name){hostAction('/api/care/uninstall',{id},{title:`Uninstall ${name}?`,body:`${name}'s own uninstaller opens in a new window. Follow its steps to finish.`,go:'Open uninstaller'});}
  async function checkUpdates(){
    updatesBusy=true;notice='';render(true);
    const res=await api('/api/care/app-updates',{});
    updatesBusy=false;updates=res.ok?(res.items||[]):[];
    if(!res.ok)notice=res.error||'Could not check for updates (winget may be missing).';
    render(true);
  }
  function updateApp(id){hostAction('/api/care/app-update',{id});}
  function fullAudit(){if(typeof navigatePage==='function'){navigatePage('settings');}}

  // ---------- rendering ----------
  function progressView(){
    const pct=progress&&progress.total?Math.round(100*(progress.done||0)/progress.total):0;
    return `<div class="sc-scanning" role="status" aria-live="polite"><div class="sc-ring" style="--p:${pct}"><span>${pct}%</span></div><div><span class="smart-eyebrow">Smart Scan</span><h2>Looking in the places junk collects…</h2><p>${e(progress?.detail||'')}</p><button type="button" class="secondary" onclick="SmartCare.cancel()">Stop</button></div></div>`;
  }
  function banner(){
    let out='';
    if(error)out+=`<div class="sc-banner sc-error" role="alert">${e(error)} <button type="button" class="secondary" onclick="SmartCare.dismiss()">Dismiss</button></div>`;
    if(notice)out+=`<div class="sc-banner" role="status">${e(notice)}</div>`;
    if(cleaning)out+=`<div class="sc-banner" role="status">Cleaning… this can take a minute for large caches.</div>`;
    if(lastClean){
      const items=lastClean.items||[];
      const skipped=items.reduce((a,r)=>a+(r.skipped_files||0),0);
      const failed=items.filter(r=>['failed','rejected'].includes(r.status));
      const manual=items.filter(r=>r.status==='manual');
      out+=`<div class="sc-banner sc-good" role="status"><b>${lastClean.freed_bytes?('Freed '+fmt(lastClean.freed_bytes)+'.'):'Done.'}</b>${lastClean.recycled_bytes?` Moved ${fmt(lastClean.recycled_bytes)} to the Recycle Bin (empty it to free that space).`:''}${skipped?` ${skipped.toLocaleString()} file(s) were in use and were left in place.`:''}${failed.length?` ${failed.length} item(s) could not be cleaned.`:''}${manual.length?` ${manual.length} item(s) need Windows Settings.`:''}
        <details><summary>What happened</summary><ul>${items.map(r=>`<li><b>${e(r.label||r.id)}</b>: ${e(r.status)}${r.freed_bytes?' · freed '+fmt(r.freed_bytes):''}${r.recycled_bytes?' · recycled '+fmt(r.recycled_bytes):''}${r.detail?' · '+e(r.detail):''}</li>`).join('')}</ul></details></div>`;
    }
    return out;
  }
  function home(){
    if(running)return progressView();
    if(!result)return `<div class="sc-hero"><div class="sc-hero-copy"><span class="smart-eyebrow">Smart Care</span><h2>Clean up and check your PC in seconds.</h2><p>Smart Scan looks only where junk collects: temp files, browser and app caches, logs, crash dumps, update leftovers and the Recycle Bin. It also finds large, old and duplicate files in your folders, and checks startup apps, installed apps and Microsoft Defender.</p><div class="sc-actions"><button type="button" class="sc-primary sc-big" onclick="SmartCare.scan()">${icon('smart',20)} Smart Scan</button><button type="button" class="secondary" onclick="SmartCare.fullAudit()">Full drive audit (slower)</button></div></div></div>${banner()}`;
    const mods=result.summary?.modules||{};
    const cl=selectedIn(categories('cleanup')),cu=selectedIn(categories('clutter'));
    const priv=categories('protection').reduce((a,c)=>a+liveItems(c).length,0);
    const st=startupItems||[];
    const apps=result.inventory?.applications?.items||[];
    const defenderInfo=result.inventory?.defender||{};
    const dup=(result.categories||[]).find(c=>c.id==='duplicates');
    const tiles=[
      ['cleanup','Cleanup',fmt(cl.b),`selected of ${fmt(foundIn(categories('cleanup')))} junk found`,true],
      ['protection','Protection',defenderInfo.ok?(defenderInfo.protected?'Protected':'Needs attention'):'Check',defenderInfo.ok?(defenderInfo.summary||''):`${priv} privacy item${priv===1?'':'s'} to review`,false],
      ['performance','Performance',`${st.filter(x=>x.enabled).length} startup apps`,`${(result.inventory?.maintenance?.tasks||[]).length} maintenance tasks ready`,false],
      ['applications','Applications',`${apps.length} apps`,'Uninstall and update',false],
      ['clutter','My Clutter',fmt(cu.b),`selected · ${dup?liveItems(dup).filter(x=>!x.keep).length:0} duplicate copies found`,true]
    ];
    const runBytes=cl.b+cu.b;
    return `${banner()}<div class="sc-results-head"><div><span class="smart-eyebrow">Smart Scan finished in ${Number(result.duration_seconds||0).toFixed(1)} s</span><h2>${runBytes?`${fmt(runBytes)} ready to clean.`:'Your PC looks tidy.'}</h2><p>Review any tile to change what gets cleaned. Nothing happens until you press Clean.</p></div><div class="sc-actions"><button type="button" class="sc-primary sc-big" ${runBytes&&!cleaning?'':'disabled'} onclick="SmartCare.confirmClean()">Clean ${fmt(runBytes)}</button><button type="button" class="secondary" onclick="SmartCare.scan()">Scan again</button></div></div>
    <div class="sc-tiles">${tiles.map(([m,t,v,sub,check])=>{const s=m==='cleanup'?cl:m==='clutter'?cu:null;return `<div class="sc-tile ${m}">${check?`<label class="sc-tile-check" title="Include in Clean"><input type="checkbox" ${s&&s.n?'checked':''} onchange="SmartCare.toggleModule('${m}',this.checked)"></label>`:''}<span class="sc-tile-art">${typeof careArtwork==='function'?careArtwork(m):icon(MODULE_INFO[m].icon,28)}</span><b class="sc-tile-title">${e(t)}</b><span class="sc-tile-value">${e(v)}</span><small>${e(sub)}</small><button type="button" class="secondary" onclick="navigatePage('${m}')">Review →</button></div>`}).join('')}</div>
    <p class="small sc-footnote">${(result.notes||[]).map(e).join(' ')}</p>`;
  }

  function categoryManager(module){
    const cats=categories(module);
    if(!cats.length)return '';
    let current=cats.find(c=>c.id===view[module])||cats[0];
    // Like CleanMyMac, only categories with findings are listed; the rest are summarised.
    const found=cats.filter(c=>liveItems(c).length||c.id===current.id);
    const emptyCount=cats.length-found.length;
    const groups=[];for(const c of found){if(!groups.includes(c.group))groups.push(c.group);}
    const side=groups.map(g=>`<div class="sc-group">${e(g)}</div>`+found.filter(c=>c.group===g).map(c=>{
      const live=liveItems(c).filter(it=>!it.keep);const sel=live.filter(it=>selected.has(it.id));const can=live.some(actionable);
      return `<div class="sc-cat ${c.id===current.id?'active':''}"><input type="checkbox" aria-label="Select ${e(c.label)}" ${can?'':'disabled'} ${sel.length&&sel.length===live.filter(actionable).length?'checked':''} onchange="SmartCare.toggleCategory('${c.id}',this.checked)"><button type="button" onclick="SmartCare.pick('${module}','${c.id}')"><span>${e(c.label)}</span><small>${live.length?fmt(live.reduce((a,it)=>a+(it.size_bytes||0),0)):'Nothing found'}</small></button></div>`;}).join('')).join('')+(emptyCount?`<p class="small sc-empty-note">Checked ${emptyCount} other place${emptyCount===1?'':'s'}: nothing to clean.</p>`:'');
    const term=view.query.trim().toLowerCase();
    let items=liveItems(current);
    if(term)items=items.filter(it=>(it.label+' '+it.path).toLowerCase().includes(term));
    const shown=items.slice(0,300);
    const rows=shown.map(it=>{
      const dis=!actionable(it);
      return `<label class="sc-item ${it.keep?'keep':''}"><input type="checkbox" ${selected.has(it.id)?'checked':''} ${dis?'disabled':''} onchange="SmartCare.toggle('${it.id}',this.checked)"><span class="sc-item-main"><b>${e(it.label)}</b><small>${e(it.path||'')}</small>${it.detail?`<small class="sc-item-detail">${e(it.detail)}</small>`:''}</span><span class="sc-item-size">${fmt(it.size_bytes||0)}${it.file_count>1?`<small>${it.file_count.toLocaleString()} files</small>`:''}</span></label>`;}).join('');
    const sel=selectedIn([current]);
    const modSel=selectedIn(cats);
    const verb=module==='clutter'?'Move to Recycle Bin':'Clean selected';
    return `<div class="sc-manager"><aside class="sc-cats" aria-label="Categories">${side}<button type="button" class="secondary sc-smart" onclick="SmartCare.smartSelect('${module}')">Smart select</button></aside>
      <section class="sc-items"><header><h3>${e(current.label)}${current.needs_admin?' <span class="perm-badge">May need administrator</span>':''}${current.safety==='review'?' <span class="perm-badge">Review first</span>':''}</h3><p>${e(current.description)}</p>${current.note?`<p class="small">${e(current.note)}</p>`:''}${current.skipped_locked_or_denied?`<p class="small">${current.skipped_locked_or_denied} folder(s) could not be read without administrator rights.</p>`:''}${current.error?`<p class="small">${e(current.error)}</p>`:''}
      ${current.id==='old_windows'&&liveItems(current).length?`<button type="button" class="secondary" onclick="SmartCare.settings('temp_files')">Open Storage settings</button>`:''}</header>
      <div class="sc-toolbar"><input type="search" placeholder="Filter" value="${e(view.query)}" oninput="SmartCare.filter(this.value)"><button type="button" class="secondary" onclick="SmartCare.toggleCategory('${current.id}',true)">Select all</button><button type="button" class="secondary" onclick="SmartCare.toggleCategory('${current.id}',false)">Deselect</button><span class="small">${sel.n} selected · ${fmt(sel.b)}</span></div>
      <div class="sc-list">${rows||`<p class="small">${e(MODULE_INFO[module].empty)}</p>`}${items.length>shown.length?`<p class="small">Showing the largest 300 of ${items.length.toLocaleString()}.</p>`:''}</div>
      <footer class="sc-footer"><span>${modSel.n} item${modSel.n===1?'':'s'} selected in ${e(MODULE_INFO[module].title)} · <b>${fmt(modSel.b)}</b></span><button type="button" class="sc-primary" ${modSel.n&&!cleaning?'':'disabled'} onclick="SmartCare.confirmClean('${module}')">${verb}</button></footer></section></div>`;
  }

  function protection(){
    const d=result?.inventory?.defender||{};
    const perms=result?.inventory?.permissions?.data||{};
    const permRows=[];
    for(const [cap,label,page] of [['webcam','Camera','privacy_camera'],['microphone','Microphone','privacy_microphone'],['location','Location','privacy_location']]){
      const apps=Array.isArray(perms[cap])?perms[cap]:(Array.isArray(perms?.capabilities?.[cap])?perms.capabilities[cap]:[]);
      permRows.push(`<div class="sc-row"><span><b>${label}</b><small>${apps.length?apps.length+' app(s) allowed':'See Windows Settings'}</small></span><button type="button" class="secondary" onclick="SmartCare.settings('${page}')">Manage</button></div>`);
    }
    return `<div class="sc-cards"><div class="sc-card"><h3>${icon('protection')} Microsoft Defender</h3><p class="${d.protected?'safe':'review'}"><b>${e(d.ok?d.summary:(d.error||'Status unavailable'))}</b></p>${d.ok?`<p class="small">Definitions ${d.signature_age_days??'?'} day(s) old · last quick scan ${d.quick_scan_age_days??'?'} day(s) ago</p>`:''}<div class="sc-actions"><button type="button" class="sc-primary" onclick="SmartCare.defender('quick_scan')">Run quick scan</button><button type="button" class="secondary" onclick="SmartCare.defender('update')">Update definitions</button><button type="button" class="secondary" onclick="SmartCare.settings('windows_security')">Open Windows Security</button></div></div>
      <div class="sc-card"><h3>App permissions</h3>${permRows.join('')}</div></div>${categoryManager('protection')}`;
  }

  function performance(){
    const tasks=result?.inventory?.maintenance?.tasks||[];
    const st=startupItems||[];
    return `<div class="sc-cards"><div class="sc-card sc-wide"><h3>${icon('performance')} Maintenance tasks</h3>${tasks.map(t=>`<div class="sc-row"><span><b>${e(t.label)}</b><small>${e(t.description)}${t.needs_admin?' · asks for administrator permission':''}${t.minutes?` · about ${t.minutes} min`:''}</small></span><button type="button" class="secondary" onclick="SmartCare.maintenance('${t.id}',${e(JSON.stringify(t.label))},${t.needs_admin?'true':'false'})">Run</button></div>`).join('')||'<p class="small">Available on Windows.</p>'}</div>
      <div class="sc-card sc-wide"><h3>Startup apps</h3><p class="small">Turn off apps you do not need right after you sign in. This works like Task Manager's Startup tab: nothing is deleted and you can turn them back on.</p>${st.map(x=>`<div class="sc-row"><span><b>${e(x.name)}</b><small>${e(x.source)} · ${e(x.command)}</small></span><label class="sc-switch"><input type="checkbox" ${x.enabled?'checked':''} onchange="SmartCare.startup(${e(JSON.stringify(x.id))},this.checked)"><span>${x.enabled?'On':'Off'}</span></label></div>`).join('')||`<p class="small">${e(result?.inventory?.startup?.error||'No startup apps found.')}</p>`}</div></div>`;
  }

  function applications(){
    let apps=(result?.inventory?.applications?.items||[]).slice();
    const term=view.appQuery.trim().toLowerCase();
    if(term)apps=apps.filter(a=>(a.name+' '+a.publisher).toLowerCase().includes(term));
    apps.sort(view.appSort==='name'?(a,b)=>a.name.localeCompare(b.name):(a,b)=>(b.size_bytes||0)-(a.size_bytes||0));
    const upd=updates===null?`<p class="small">Checks winget for newer versions. This uses the internet.</p><button type="button" class="sc-primary" ${updatesBusy?'disabled':''} onclick="SmartCare.checkUpdates()">${updatesBusy?'Checking…':'Check for updates'}</button>`
      :(updates.length?updates.map(u=>`<div class="sc-row"><span><b>${e(u.name)}</b><small>${e(u.version)} → ${e(u.available)}</small></span><button type="button" class="secondary" onclick="SmartCare.updateApp(${e(JSON.stringify(u.id))})">Update</button></div>`).join(''):'<p class="small">All apps winget knows about are up to date.</p>');
    return `<div class="sc-cards"><div class="sc-card sc-wide"><h3>${icon('applications')} Updater</h3>${upd}</div>
      <div class="sc-card sc-wide"><h3>Uninstaller</h3><div class="sc-toolbar"><input type="search" placeholder="Search apps" value="${e(view.appQuery)}" oninput="SmartCare.appFilter(this.value)"><select onchange="SmartCare.appSortBy(this.value)"><option value="size" ${view.appSort==='size'?'selected':''}>Largest first</option><option value="name" ${view.appSort==='name'?'selected':''}>Name</option></select><span class="small">${apps.length} apps</span></div>
      <div class="sc-list">${apps.slice(0,400).map(a=>`<div class="sc-row"><span><b>${e(a.name)}</b><small>${e([a.publisher,a.version,a.scope==='user'?'just you':'all users'].filter(Boolean).join(' · '))}</small></span><span class="sc-item-size">${a.size_bytes?fmt(a.size_bytes):''}</span><button type="button" class="secondary" onclick="SmartCare.uninstall(${e(JSON.stringify(a.id))},${e(JSON.stringify(a.name))})">Uninstall</button></div>`).join('')||`<p class="small">${e(result?.inventory?.applications?.error||'No apps found.')}</p>`}</div></div></div>`;
  }

  function modulePage(module){
    if(running)return progressView();
    if(!result)return `<div class="sc-card sc-invite"><div><b>Run Smart Scan to work on ${e(MODULE_INFO[module].title)}</b><p class="small">It finishes in seconds and lets you clean, switch off startup apps, uninstall and update apps from here.</p></div><button type="button" class="sc-primary" onclick="SmartCare.scan()">Smart Scan</button></div>${banner()}`;
    const head=`<div class="sc-module-head"><div><span class="smart-eyebrow">Smart Care · ${e(MODULE_INFO[module].title)}</span></div><div class="sc-actions"><button type="button" class="secondary" onclick="navigatePage('home')">← Smart Scan results</button><button type="button" class="secondary" onclick="SmartCare.scan()">Scan again</button></div></div>`;
    const body=module==='protection'?protection():module==='performance'?performance():module==='applications'?applications():categoryManager(module);
    return head+banner()+body;
  }

  let currentModule='home';
  function render(keepScroll){
    const host=q('#smartCare');if(!host)return;
    const show=['home','cleanup','protection','performance','applications','clutter'].includes(currentModule);
    host.classList.toggle('hidden',!show);
    if(!show)return;
    const y=window.scrollY;
    host.innerHTML=currentModule==='home'?home():modulePage(currentModule);
    if(keepScroll)window.scrollTo(0,y);
  }
  function onPage(name){currentModule=name;render();}
  function filter(v){view.query=v;render(true);const i=q('.sc-toolbar input[type=search]');if(i){i.focus();i.setSelectionRange(v.length,v.length);}}
  function appFilter(v){view.appQuery=v;render(true);const i=q('.sc-toolbar input[type=search]');if(i){i.focus();i.setSelectionRange(v.length,v.length);}}
  function appSortBy(v){view.appSort=v;render(true);}
  function dismiss(){error='';render(true);}
  async function resume(){const s=await api('/api/care/status');if(s.running){running=true;progress=s.progress;render();poll();}else if(s.has_result){const data=await api('/api/care/result');if(data.categories){applyResult(data);render();}}}

  return {scan,cancel,toggle,toggleCategory,toggleModule,smartSelect,pick,confirmClean,runClean,closeDialog,startup,maintenance,defender,settings,uninstall,checkUpdates,updateApp,fullAudit,onPage,filter,appFilter,appSortBy,dismiss,resume,
    hasResult:()=>!!result,_state:()=>({result,selected:[...selected],done:[...done],lastClean,running,error,notice})};
})();
