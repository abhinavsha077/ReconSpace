import shutil
import subprocess
import unittest
from importlib.resources import files

from reconspace.webapp import _html


class GuidedCareTests(unittest.TestCase):
    def test_guided_resources_and_scan_recovery_are_in_html(self):
        html = _html()
        self.assertNotIn('__CARE_FLOW__', html)
        for element in ('flowNavigation', 'flowContent', 'flowDialog'):
            self.assertIn(f'id="{element}"', html)
        for hook in ("CareFlow.enterPage(careView?'care':name)", 'CareFlow.scanFailed()',
                     'CareFlow.scanFinished(currentPage)', 'CareFlow.cancelled()', 'CareFlow.failed()'):
            self.assertIn(hook, html)
        self.assertIn('body[data-flow-stage=review]', html)

    @unittest.skipUnless(shutil.which('node'), 'Node unavailable for JS regression')
    def test_review_rows_estimates_and_report_replacement(self):
        script = files('reconspace').joinpath('assets', 'care-flow.js').read_text(encoding='utf-8')
        # Expose private pure/state helpers only inside this isolated test process.
        script = script.replace('return {enterPage,',
                                'return {testing:{rows,estimate,selectable,syncReport,selected,planText},enterPage,')
        prelude = """
const assert=require('node:assert/strict');
let REPORT={stats:{root:'T:/fixture'},findings:[null,[],
 {title:'Cache',disposition:'probably_safe_cleanup',estimated_reclaimable_bytes:12},
 {title:'Archive',disposition:'manual_review'},
 {title:'Environment',disposition:'intentional_tooling'}],
 duplicates:[{paths:['a','b'],reclaimable_bytes:64}]};
const renderCareResults=()=>{},renderMetrics=()=>{};
let currentPage='reports',destination=null;
const navigatePage=page=>{destination=page;};
"""
        cases = """
const t=CareFlow.testing;t.syncReport();
assert.equal(t.rows('cleanup','safe').length,1);
assert.equal(t.rows('cleanup','manual').length,1);
const protectedRow=t.rows('cleanup','protected')[0];
assert.equal(t.selectable(protectedRow),false);
assert.equal(t.estimate(t.rows('clutter','duplicates')[0]),64);
const row=t.rows('cleanup','safe')[0];t.selected.set(row.key,row);
assert.match(t.planText(),/PLAN ONLY — NO EXECUTION/);
assert.match(t.planText(),/Cache/);
const previous=REPORT;CareFlow.scanStarted();REPORT=null;t.syncReport();
assert.equal(t.selected.size,1);CareFlow.scanFailed();
assert.equal(REPORT,previous);assert.equal(t.selected.size,1);
CareFlow.scanStarted();REPORT=null;
assert.equal(CareFlow.failed(),true);assert.equal(REPORT,previous);
assert.equal(destination,'reports');assert.equal(t.selected.size,1);
REPORT={findings:[]};t.syncReport();assert.equal(t.selected.size,0);
assert.deepEqual(t.rows('cleanup','safe'),[]);
"""
        subprocess.run([shutil.which('node'), '-e', prelude + script + cases],
                       check=True, capture_output=True, text=True)

    def test_care_flow_css_and_html_contain_cleaner_components(self):
        html = _html()
        self.assertIn("CareFlow.confirmCleanup()", html)
        self.assertIn("Clean Selected Items", html)
        self.assertIn(".flow-clean-alert", html)
        self.assertIn(".flow-clean-preview", html)
        self.assertIn(".flow-clean-path", html)
        self.assertIn(".flow-review-actions", html)

    @unittest.skipUnless(shutil.which('node'), 'Node unavailable for JS regression')
    def test_cleanup_confirmation_and_execution(self):
        script = files('reconspace').joinpath('assets', 'care-flow.js').read_text(encoding='utf-8')
        script = script.replace('return {enterPage,',
                                'return {testing:{rows,estimate,selectable,syncReport,selected,planText},enterPage,')
        prelude = """
const assert=require('node:assert/strict');
let REPORT={
  stats:{root:'C:/Windows/Temp'},
  findings:[
    {title:'Temp File',path:'C:/temp/cache.tmp',disposition:'probably_safe_cleanup',estimated_reclaimable_bytes:1024}
  ]
};
const renderCareResults=()=>{},renderMetrics=()=>{};
let currentPage='cleanup',destination=null;
const navigatePage=page=>{destination=page;};
const esc=s=>String(s);
const bytes=n=>n+' B';
let lastDialogHtml='', dialogOpened=false;
const mockDialog={
  open:false,
  showModal(){this.open=true;dialogOpened=true;},
  close(){this.open=false;dialogOpened=false;},
  set innerHTML(val){lastDialogHtml=val;}
};
let lastContentHtml='';
const mockContent={
  classList:{remove(){},add(){}},
  set innerHTML(val){lastContentHtml=val;}
};
const mockNav={
  classList:{remove(){},add(){}},
  set innerHTML(val){}
};
const document={
  body:{dataset:{}},
  querySelector(sel){
    if(sel==='#flowDialog')return mockDialog;
    if(sel==='#flowContent')return mockContent;
    if(sel==='#flowNavigation')return mockNav;
    if(sel==='#btnExecuteCleanup')return {disabled:false,textContent:''};
    return null;
  },
  querySelectorAll(){return [];}
};
let fetchCall=null;
global.fetch=async (url,opts)=>{
  fetchCall={url,opts};
  return {
    ok:true,
    json:async ()=>({
      ok:true,
      recycled_count:1,
      rejected_count:0,
      freed_bytes:1024,
      recycled_paths:['C:/temp/cache.tmp'],
      rejected_items:[]
    })
  };
};
global.token='secret-token';
global.location={search:'?token=secret-token'};
"""
        cases = r"""
(async ()=>{
  const t=CareFlow.testing;
  t.syncReport();
  const item=t.rows('cleanup','safe')[0];
  t.selected.set(item.key,item);

  // 1. Confirm dialog
  CareFlow.confirmCleanup();
  assert.equal(dialogOpened,true);
  assert.match(lastDialogHtml,/Clean 1 Selected Items/);
  assert.match(lastDialogHtml,/Windows Recycle Bin/);
  assert.match(lastDialogHtml,/C:\/temp\/cache\.tmp/);

  // 2. Execute cleanup
  await CareFlow.executeCleanup();
  assert.equal(fetchCall.url,'/api/execute-cleanup');
  const body=JSON.parse(fetchCall.opts.body);
  assert.deepEqual(body.paths,['C:/temp/cache.tmp']);
  assert.equal(body.confirm,true);
  assert.equal(t.selected.size,0);
  assert.equal(REPORT.findings.length,0);
  assert.match(lastContentHtml,/Successfully Recycled 1 Items/);
  assert.match(lastContentHtml,/1024 B/);
})().catch(err=>{ console.error(err); process.exit(1); });
"""
        subprocess.run([shutil.which('node'), '-e', prelude + script + cases],
                       check=True, capture_output=True, text=True)
