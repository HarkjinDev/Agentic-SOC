/* The browser never executes Skill bodies or event-provided HTML. */
'use strict';
const $ = id => document.getElementById(id);
const escapeHTML = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const short = (v,n=150) => String(v ?? '').slice(0,n);
// Enterprise ATT&CK tactic IDs. Older STIX snapshots can still use defense-evasion.
const attackTacticIds = Object.freeze({
  'reconnaissance':'TA0043','resource-development':'TA0042','initial-access':'TA0001',
  'execution':'TA0002','persistence':'TA0003','privilege-escalation':'TA0004',
  'stealth':'TA0005','defense-evasion':'TA0005','defense-impairment':'TA0112',
  'credential-access':'TA0006','discovery':'TA0007','lateral-movement':'TA0008',
  'collection':'TA0009','command-and-control':'TA0011','exfiltration':'TA0010','impact':'TA0040'
});
function formatAttackTactic(value){
 const slug=String(value??'').trim().toLowerCase();
 if(!slug)return '전술 미지정';
 const title=slug.split('-').map(part=>part.charAt(0).toUpperCase()+part.slice(1)).join(' ');
 return `${attackTacticIds[slug]?`(${attackTacticIds[slug]}) `:''}전술 ${title}`;
}
// API/SQLite timings remain in milliseconds. Only the UI converts to seconds.
function formatDurationSec(value){
 if(value===null || value===undefined || value==='')return '—';
 const ms=Number(value);
 return Number.isFinite(ms)&&ms>=0?(ms/1000).toFixed(2)+' sec':'—';
}

// The backend deliberately stores UTC timestamps with offsets. Display KST,
// never raw UTC substrings. All legacy DB timestamps remain unchanged.
const kstClock = new Intl.DateTimeFormat('en-GB', {timeZone:'Asia/Seoul', hour:'2-digit', minute:'2-digit', second:'2-digit', hourCycle:'h23'});
const kstDate = new Intl.DateTimeFormat('en-CA', {timeZone:'Asia/Seoul', year:'numeric', month:'2-digit', day:'2-digit', hourCycle:'h23'});
function parseUtcDate(value){
  if(!value) return null;
  const raw=String(value);
  const date=new Date(/(?:Z|[+-]\d{2}:?\d{2})$/i.test(raw)?raw:raw+'Z');
  return Number.isNaN(date.getTime())?null:date;
}
function formatKstClock(value){const d=parseUtcDate(value);return d?kstClock.format(d)+' KST':'—';}
function formatKstDateTime(value){
  const d=parseUtcDate(value);if(!d)return '—';
  const p=Object.fromEntries(kstDate.formatToParts(d).filter(x=>x.type!=='literal').map(x=>[x.type,x.value]));
  return `${p.year}-${p.month}-${p.day} ${kstClock.format(d)} KST`;
}
const state = {cases:[],caseId:null,runId:null,trace:[],channel:'all',skill:null,stream:null,section:'overview',casePayload:null,skillOffset:0,statusWatch:0,settingsDirty:false,verifyingModels:false,engineInitialized:false,evalLevel:'L1',evalCaseCache:{},attackOffset:0,attackItems:[],attackTacticsLoaded:false,localSkillNames:new Set(),runStatus:null,activeRuns:[],activeRefreshBusy:false,manageOffset:0,manageCases:[],manageLimit:100};
// Only the human-readable label changes; actual skill IDs remain stable for policy and replay.
function displaySkillName(name,source=''){
 const id=String(name??'');
 const local=source==='local'||state.localSkillNames.has(id);
 return local?'(local) '+id.replace(/-v\d{3,}$/,''):id;
}
async function loadLocalSkillNames(){
 try{const data=await api('/api/skill-labels');state.localSkillNames=new Set(data.local_skill_ids||[]);}
 catch(e){console.warn('Local Skill label metadata unavailable',e);}
}
function updateReportButton(status){
 state.runStatus=String(status||'');
 const btn=$('downloadMarkdownBtn');
 btn.disabled=!state.runId||!['completed','failed','cancelled'].includes(state.runStatus);
 btn.title=btn.disabled?'분석 완료 후 저장할 수 있습니다':'현재 선택된 실행 결과를 Markdown으로 저장';
 updateStopButton();
}
function updateStopButton(){
 const btn=$('stopRunBtn');if(!btn)return;
 const active=state.activeRuns.find(x=>x.run_id===state.runId);
 btn.disabled=!active || !active.can_cancel || !['queued','running'].includes(state.runStatus);
 btn.title=btn.disabled?'현재 선택된 분석 실행을 중지할 수 없습니다':'현재 선택한 분석만 중단합니다';
}
function renderActiveRuns(runs){
 const list=runs||[];
 $('activeRunsCount').textContent=list.length+'건 실행 중';
 const markup=list.length?list.map(run=>{
  const running=run.status==='running'?'실행 중':run.status==='cancelling'?'중지 처리 중':'대기';
  const recent=run.last_event?.replaceAll('_',' ')||'대기';
  const elapsed=run.elapsed_seconds==null?'—':run.elapsed_seconds+'초';
  return `<div class="active-run-entry"><div><strong>${escapeHTML(run.title)} · ${escapeHTML(running)}</strong>
  <div class="run-meta"><span>Run: ${escapeHTML(run.run_id)}</span><span>${escapeHTML(run.run_mode)}</span>
  <span>현재 Agent: ${escapeHTML(run.current_agent||'대기')}</span><span>진행: ${escapeHTML(recent)}</span>
  <span>경과: ${escapeHTML(elapsed)}</span><span>최근 기록: ${escapeHTML(formatKstClock(run.last_event_at))}</span></div></div>
  <button type="button" data-stop-run="${escapeHTML(run.run_id)}" ${run.can_cancel?'':'disabled'}>${run.status==='cancelling'?'중지 중…':'■ 중지'}</button></div>`;
 }).join(''):'<div class="muted inset">진행 중인 분석이 없습니다.</div>';
 for(const id of ['activeRunsOverview','activeRunsCases']){
  const el=$(id);if(!el)continue;el.innerHTML=markup;
  el.querySelectorAll('[data-stop-run]').forEach(btn=>btn.onclick=()=>stopRunById(btn.dataset.stopRun));
 }
 const selected=list.find(x=>x.run_id===state.runId);
 $('currentStage').textContent=selected?`${selected.current_agent||'대기'} · ${selected.last_event?.replaceAll('_',' ')||selected.status}`:
   (['running','queued','cancelling'].includes(state.runStatus)?'상태 확인 중':String(state.runStatus||'대기').toUpperCase());
 updateStopButton();
}
async function refreshActiveRuns(){
 if(state.activeRefreshBusy)return;
 state.activeRefreshBusy=true;
 try{
  const data=await api('/api/runs/active');state.activeRuns=data.runs||[];
  renderActiveRuns(state.activeRuns);
  if(state.runId && ['queued','running','cancelling'].includes(state.runStatus) &&
     !state.activeRuns.some(x=>x.run_id===state.runId)){
    const runId=state.runId;
    const result=await api('/api/runs/'+encodeURIComponent(runId));
    if(runId===state.runId && ['completed','failed','cancelled'].includes(result.status)){
      updateReportButton(result.status);$('traceStatus').textContent=result.status.toUpperCase();
      $('statRun').textContent=result.status.toUpperCase();
      await loadFacts(runId);await loadFindings(runId);await loadMetrics(runId);
      await refreshCases();
    }
  }
 }catch(e){console.warn('Live run monitor unavailable',e);}finally{state.activeRefreshBusy=false;}
}
async function stopRunById(runId){
 const active=state.activeRuns.find(x=>x.run_id===runId);
 if(!active?.can_cancel)return;
 if(!window.confirm(`선택한 실행 ${runId}만 중지할까요?
완료된 Fact와 Finding은 유지됩니다.
모델 제공자의 이미 접수된 요청은 취소되지 않거나 비용이 발생할 수 있습니다.`))return;
 let token=$('adminToken').value.trim();
 if(!token)token=window.prompt('중지 권한 확인: SOC_ADMIN_TOKEN 입력 (저장되지 않음)')||'';
 if(!token){toast('중지 요청이 취소됐습니다.');return;}
 try{
  const resp=await api('/api/runs/'+encodeURIComponent(runId)+'/cancel',{
   method:'POST',headers:{'X-Admin-Token':token},body:'{}'
  });
  toast(resp.status==='cancelled'?'실행 중단 완료.':'중지 요청을 보냈습니다.');
  if(runId===state.runId){updateReportButton(resp.status);$('traceStatus').textContent=resp.status.toUpperCase();}
  await refreshActiveRuns();
 }catch(e){toast('중지 실패: '+e.message);}
}

async function downloadRunMarkdown(){
 const runId=state.runId;
 if(!runId || !['completed','failed','cancelled'].includes(state.runStatus))return;
 const btn=$('downloadMarkdownBtn');btn.disabled=true;
 try{
  const res=await fetch('/api/runs/'+encodeURIComponent(runId)+'/report.md',{cache:'no-store'});
  if(!res.ok){const err=await res.json().catch(()=>({}));throw new Error(apiErrorMessage(err.detail??err,res.status));}
  const blob=await res.blob();
  const url=URL.createObjectURL(blob);
  const a=document.createElement('a');
  a.href=url;a.download='Agentic_SOC_'+runId.replace(/[^a-zA-Z0-9_-]/g,'_')+'.md';
  document.body.appendChild(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
  toast('Markdown 보고서 저장을 시작했습니다.');
 }catch(e){toast('MD 저장 실패: '+e.message);}
 finally{updateReportButton(state.runStatus);}
}
let toastTimer;
function toast(message){ const el=$('toast'); el.textContent=String(message);el.classList.add('show');clearTimeout(toastTimer);toastTimer=setTimeout(()=>el.classList.remove('show'),4500);}
function apiErrorMessage(detail,status){
 if(typeof detail==='string')return detail;
 if(Array.isArray(detail))return detail.slice(0,5).map(x=>{
   if(typeof x==='string')return x;
   const where=Array.isArray(x?.loc)?x.loc.filter(p=>p!=='body').join('.'):'';
   return (where?where+': ':'')+String(x?.msg||x?.message||x?.type||'입력값 오류');
 }).join(' / ');
 if(detail&&typeof detail==='object')return String(detail.message||detail.error||JSON.stringify(detail));
 return 'HTTP '+status;
}
async function api(url, options={}){const res=await fetch(url,{cache:'no-store',...options,headers:{'Content-Type':'application/json',...(options.headers||{})}});const data=await res.json().catch(()=>({}));if(!res.ok)throw new Error(apiErrorMessage(data.detail??data,res.status));return data;}
// Public GitHub release: administrator credentials must be provided by the local owner.
const ADMIN_TOKEN_SESSION_KEY='agentic-soc-admin-token-session-v8';
const ADMIN_TOKEN_LOCAL_KEY='agentic-soc-admin-token-local-v8';
function tokenStorageRead(storage,key){try{return storage?.getItem(key)||'';}catch(_){return '';}}
function tokenStorageWrite(storage,key,value){try{if(value)storage?.setItem(key,value);else storage?.removeItem(key);}catch(_){/* Disabled or quota-limited browser storage. */}}
function safeTokenStorage(kind){try{return window[kind];}catch(_){return null;}}
function updateAdminTokenHint(){
 const note=$('adminTokenStorageHint');if(!note)return;
 note.textContent=$('rememberAdminToken').checked
  ?'이 브라우저에 저장됩니다. 같은 기기를 사용하는 사람이나 브라우저 확장 기능에 노출될 수 있습니다. 공용 기기에서는 사용하지 마세요.'
  :'현재 브라우저 탭에서만 유지됩니다. 브라우저를 닫으면 다시 입력해야 합니다.';
}
function restoreAdminToken(){
 const savedLocal=tokenStorageRead(safeTokenStorage('localStorage'),ADMIN_TOKEN_LOCAL_KEY);
 const savedSession=tokenStorageRead(safeTokenStorage('sessionStorage'),ADMIN_TOKEN_SESSION_KEY);
 $('adminToken').value=savedLocal||savedSession||'';
 $('rememberAdminToken').checked=Boolean(savedLocal);
 updateAdminTokenHint();
}
function persistAdminToken(){
 const token=$('adminToken').value.trim();
 tokenStorageWrite(safeTokenStorage('sessionStorage'),ADMIN_TOKEN_SESSION_KEY,token);
 tokenStorageWrite(safeTokenStorage('localStorage'),ADMIN_TOKEN_LOCAL_KEY,$('rememberAdminToken').checked?token:'');
 updateAdminTokenHint();
}
function forgetAdminToken(){
 $('adminToken').value='';$('rememberAdminToken').checked=false;
 tokenStorageWrite(safeTokenStorage('localStorage'),ADMIN_TOKEN_LOCAL_KEY,'');
 tokenStorageWrite(safeTokenStorage('sessionStorage'),ADMIN_TOKEN_SESSION_KEY,'');
 updateAdminTokenHint();loadModelStatus();loadCredentialStatus();toast('브라우저 저장값을 지웠습니다. 필요하면 새 관리자 토큰을 입력하세요.');
}

function tokenHeader(){return {'X-Admin-Token':$('adminToken').value.trim()};}
function section(name,filter=''){
 state.section=name;
 document.querySelectorAll('.panel').forEach(p=>p.classList.add('hidden'));
 const panel=$('panel-'+name);if(!panel)return;panel.classList.remove('hidden');
 document.querySelectorAll('[data-section]').forEach(b=>b.classList.toggle('selected',b.dataset.section===name));
 document.querySelectorAll('.rail-btn').forEach(b=>b.classList.toggle('active',b.dataset.section===name));
 $('crumb').textContent=({overview:'대시보드',cases:'케이스 · 이벤트',skills:'Skill 라이브러리',attack:'ATT&CK 라이브러리',settings:'환경 설정',evaluations:'모델 평가'})[name]||name;
 if(name==='skills')loadSkills();if(name==='attack')loadAttackLibrary();
 if(name==='cases')refreshCases();if(name==='settings')loadSettings();if(name==='evaluations')loadEvaluation();
 window.scrollTo(0,0);
}
async function refreshOverview(){try{
 const h=await api('/api/health');$('statSkills').textContent=h.indexed_skills;$('sideSkillCount').textContent=h.indexed_skills;
 $('upstreamText').textContent=`외부 ${h.upstream_skills} · 로컬 ${h.indexed_skills-h.upstream_skills}`;
 $('systemStatus').textContent='로컬 API 연결됨';
 // Deployment UI must default to real Docker Agent even when a legacy .env says demo.
 if(!state.engineInitialized){document.querySelector('input[name="engine"][value="docker-agent"]').checked=true;state.engineInitialized=true;}
 }catch(e){$('systemStatus').textContent='API 연결 끊김';toast(e.message);}await refreshCases();}
async function refreshCases(){try{state.cases=await api('/api/cases');$('statCases').textContent=state.cases.length;renderCases();if(!$('caseManageTab').classList.contains('hidden'))loadManagedCases();}catch(e){toast(e.message);}}
function renderCases(){const list=$('caseList');if(!state.cases.length){list.innerHTML='<div class="muted inset">등록된 케이스가 없습니다.</div>';return;}list.innerHTML=state.cases.map(c=>`<div class="case-entry" data-case="${escapeHTML(c.id)}"><span class="trace-circle">◈</span><div><strong>${escapeHTML(c.title)}</strong><small>${escapeHTML(c.id)} · ${escapeHTML(formatKstDateTime(c.created_at))}</small></div><span class="tag">${escapeHTML(c.status)}</span></div>`).join('');list.querySelectorAll('[data-case]').forEach(el=>el.onclick=()=>openCase(el.dataset.case));}
function selectCaseTab(tab){
 const analyze=tab!=='manage';
 $('caseAnalyzeTab').classList.toggle('hidden',!analyze);
 $('caseManageTab').classList.toggle('hidden',analyze);
 $('caseTabAnalyze').classList.toggle('active',analyze);
 $('caseTabManage').classList.toggle('active',!analyze);
 $('caseTabAnalyze').setAttribute('aria-selected',String(analyze));
 $('caseTabManage').setAttribute('aria-selected',String(!analyze));
 if(!analyze)loadManagedCases();
}
function renderManagedCases(){
 const list=$('caseManageList');if(!list)return;
 const q=($('caseManageSearch')?.value||'').toLowerCase().trim();
 const filtered=state.manageCases;
 list.innerHTML=filtered.length?filtered.map(c=>{
  const busy=['queued','running','cancelling'].includes(c.status)||state.activeRuns.some(r=>r.case_id===c.id);
  return `<div class="case-manage-entry"><div class="case-details"><strong>${escapeHTML(c.title)}</strong><small>${escapeHTML(c.id)} · ${escapeHTML(c.status)} · ${escapeHTML(formatKstDateTime(c.created_at))}</small></div><div class="case-manage-actions"><button type="button" data-manage-open="${escapeHTML(c.id)}">조회</button><button type="button" class="delete-case" data-manage-delete="${escapeHTML(c.id)}" ${busy?'disabled title="실행 중에는 삭제할 수 없습니다"':''}>삭제</button></div></div>`;
 }).join(''):'<div class="muted inset">일치하는 케이스가 없습니다.</div>';
 list.querySelectorAll('[data-manage-open]').forEach(b=>b.onclick=async()=>{selectCaseTab('analyze');await openCase(b.dataset.manageOpen);});
 list.querySelectorAll('[data-manage-delete]').forEach(b=>b.onclick=()=>deleteManagedCase(b.dataset.manageDelete));
 $('caseManagePage').textContent=(Math.floor(state.manageOffset/state.manageLimit)+1)+' 페이지';
 $('caseManagePrev').disabled=state.manageOffset===0;
 $('caseManageNext').disabled=state.manageCases.length<state.manageLimit;
}
async function loadManagedCases(){
 try{const p=new URLSearchParams({limit:String(state.manageLimit),offset:String(state.manageOffset),q:$('caseManageSearch').value.trim()});
 state.manageCases=await api('/api/cases?'+p);renderManagedCases();}
 catch(e){toast('케이스 목록 조회 실패: '+e.message);}
}
async function deleteManagedCase(id){
 const c=state.cases.find(x=>x.id===id);if(!c)return;
 if(!window.confirm(`케이스 '${c.title}' (${id})를 삭제할까요?\n실행 이력·증거·Finding도 영구 삭제됩니다.`))return;
 let token=$('adminToken').value.trim();
 if(!token)token=window.prompt('삭제 권한 확인: 관리자 토큰 입력 (저장되지 않음)')||'';
 if(!token){toast('삭제가 취소됐습니다.');return;}
 try{
  await api('/api/cases/'+encodeURIComponent(id),{method:'DELETE',headers:{'X-Admin-Token':token}});
  if(state.caseId===id){if(state.stream){state.stream.close();state.stream=null;}state.caseId=null;state.casePayload=null;state.runId=null;state.trace=[];state.runStatus=null;$('eventJson').value='';$('runIdText').textContent='실행 선택 없음';$('runMetrics').textContent='성능 기록이 없습니다.';$('overviewCase').textContent='선택된 케이스가 없습니다.';$('currentCaseStatus').textContent='케이스 없음';updateReportButton('');renderTrace();renderFacts([]);renderFindings([]);}
  delete state.evalCaseCache[id];
  await refreshCases();await loadManagedCases();toast('케이스와 관련 실행 기록을 삭제했습니다.');
 }catch(e){toast('삭제 실패: '+e.message);}
}
async function openCase(id){try{selectCaseTab('analyze');if(state.stream){state.stream.close();state.stream=null;}const c=await api('/api/cases/'+encodeURIComponent(id));state.caseId=id;state.casePayload=c.payload;$('createRunBtn').textContent='새 분석 실행';$('eventJson').value=JSON.stringify(c.payload,null,2);setSampleChoice('');state.runId=c.runs[0]?.id||null;$('runIdText').textContent=state.runId||'실행 선택 없음';$('currentCaseStatus').textContent=c.status.toUpperCase();$('overviewCase').innerHTML=`<strong>${escapeHTML(c.title)}</strong><p class="muted">${escapeHTML(c.source)} · ${escapeHTML(c.id)}</p><p class="muted">Status: ${escapeHTML(c.status)}</p>`;section('cases');if(state.runId){const run=await api('/api/runs/'+encodeURIComponent(state.runId));$('traceStatus').textContent=run.status.toUpperCase();updateReportButton(run.status);$('statRun').textContent=run.status.toUpperCase();$('runModeText').textContent=run.engine;const trace=await api('/api/runs/'+encodeURIComponent(state.runId)+'/trace');state.trace=trace.map(x=>({id:x.id,agent:x.agent,type:x.type,details:x.details,created_at:x.created_at}));renderTrace();await loadFacts(state.runId);await loadFindings(state.runId);await loadMetrics(state.runId);if(['queued','running','cancelling'].includes(run.status))attachStream(id,state.runId,state.trace.at(-1)?.id||0);}else{updateReportButton('');state.trace=[];renderTrace();renderFacts([]);renderFindings([]);renderRunActivity({skills:[],tools:[]});$('runMetrics').textContent='성능 기록이 없습니다.';}}catch(e){toast(e.message);}}
function formatDetail(entry){const d=entry.details||{};
if(entry.type==='root_skill_plan'){
  const rec=d.recommendations||{};
  const lines=['L1','L2','L3'].map(level=>`<div><b>${level}</b>: ${escapeHTML((rec[level]||[]).map(name=>displaySkillName(name)).join(', ')||'none')}</div>`);
  const cls=d.classification||{};
  return `<b>ROOT · Skill Recommendation Plan</b><p>${escapeHTML(cls.incident_class||'')} / ${escapeHTML(cls.incident_subtype||'')}</p>${lines.join('')}`;
}
if(entry.type==='skill_candidates'){
  const selected=(d.candidates||[]).map(x=>`${displaySkillName(x.name)} (${x.score??'—'})`);
  return `<b>Recommended ${escapeHTML(d.recommended_count??0)} · Selected ${escapeHTML(d.chosen_count??selected.length)}</b><p>${escapeHTML(selected.join(', ')||'none')}</p><p class="muted">Policy denied: ${escapeHTML((d.policy_denied||[]).length)}</p>`;
}
if(entry.type==='attack_mapping_assessed'){
 const a=(d.accepted||[]), pending=d.unmapped_reason;
 const verified=a.length?a.join(', '):'none';
 const evaluated=(d.auto_accepted||[]).map(x=>`${x.id}: ${x.basis}`).join('; ');
 const required=(d.evidence_required_to_map||[]).join('; ');
 const caveats=(d.candidate_assessments||[]).map(x=>`${x.id}: ${x.mapping_confidence} confidence; adversarial use ${x.adversarial_use}`).join('; ');
 return `<b>ATT&CK Behavioral Mapping Assessment</b><p>Mapped: ${escapeHTML(verified)} · Catalog: ${escapeHTML(d.catalog_version||'unavailable')}</p><p>${escapeHTML(pending||'Cited behavioral hypothesis; malicious intent not established')}</p>${evaluated?`<p>${escapeHTML(evaluated)}</p>`:''}${caveats?`<p>${escapeHTML(caveats)}</p>`:''}${required?`<p>Required evidence: ${escapeHTML(required)}</p>`:''}`;
}
if(entry.type==='finding_validation_attached')return `<b>Finding Verification Revision</b><p>${escapeHTML(d.source_agent||'')} linked ${escapeHTML(d.check_count||0)} cited hypothesis checks to ${escapeHTML(d.finding_id||'')} without changing severity or ATT&CK.</p>`;
if(entry.type==='coordinator_evidence_constraints')return `<b>ROOT Evidence Boundaries</b><p>${escapeHTML((d.constraints||[]).join(' '))}</p>`;
if(entry.type==='docker_agent_latency_checkpoint')return `<b>Docker Agent Timing</b><p>${escapeHTML(d.milestone||'')}: ${escapeHTML(d.elapsed_ms||0)} ms since request started (approx.)</p>`;
if(entry.type==='coordinator_feasibility_guard')return `<b>ROOT Review · L3 Deferred</b><p>No additional independently verifiable evidence is available from this case. ${escapeHTML(d.reason||'')}</p><p>Next action: collect missing logs and telemetry, then reassess</p>`;
if(entry.type==='finding_confidence_calibrated')return `<b>Finding Confidence Calibrated</b><p>${escapeHTML(d.old||'')} → ${escapeHTML(d.new||'')} · ${escapeHTML(d.reason||'')}</p>`;
if(entry.type==='post_tool_inference_skipped')return `<b>Redundant Inference Skipped</b><p>No newly completed tool results; an additional model call was avoided.</p>`;
if(entry.type==='report_quality_warning')return `<b>L3 Report Quality Warning</b><p>Missing: ${escapeHTML((d.missing_sections||[]).join(', '))}</p><p>No report sections were fabricated.</p>`;
if(entry.type==='agent_message'){const r=d.result||{};const lines=[];if(r.observations?.length)lines.push(`<b>Observations (${r.observations.length})</b><ul>${r.observations.slice(0,8).map(x=>`<li><span class="muted-mono">[${escapeHTML(x.evidence_id)}]</span> ${escapeHTML(x.summary||JSON.stringify(x.summary||x.value||x.field||''))}</li>`).join('')}</ul>`);if(r.hypotheses?.length)lines.push(`<b>Hypotheses</b><ul>${r.hypotheses.map(x=>`<li>${escapeHTML(x)}</li>`).join('')}</ul>`);if(r.hypothesis_checks?.length)lines.push(`<b>Hypothesis validation</b><ul>${r.hypothesis_checks.slice(0,8).map(x=>`<li><b>${escapeHTML(x.state)}</b> — ${escapeHTML(x.statement)} (${escapeHTML((x.evidence_refs||[]).join(', '))}): ${escapeHTML(x.reason)}</li>`).join('')}</ul>`);if(r.missing_evidence?.length)lines.push(`<b>Missing evidence</b><ul>${r.missing_evidence.map(x=>`<li>${escapeHTML(x)}</li>`).join('')}</ul>`);if(r.incident_report){const rep=r.incident_report;lines.push(`<details class="incident-report"><summary><b>Draft Incident Report (L3)</b></summary><p><b>Executive summary</b>: ${escapeHTML(rep.executive_summary||'')}</p><p><b>Investigation</b>: ${escapeHTML(rep.investigation_summary||'')}</p><p><b>Evidence</b>: ${escapeHTML((rep.evidence_refs||[]).join(', '))}</p><p><b>Detection improvements</b></p><ul>${(rep.detection_improvements||[]).map(x=>`<li>${escapeHTML(x)}</li>`).join('')}</ul><p><b>Follow-up</b></p><ul>${(rep.follow_up||[]).map(x=>`<li>${escapeHTML(x)}</li>`).join('')}</ul><p><b>Limitations</b></p><ul>${(rep.limitations||[]).map(x=>`<li>${escapeHTML(x)}</li>`).join('')}</ul></details>`);}lines.push(`<div class="trace-meta">${escapeHTML(r.confidence_note||'')}</div>`);return lines.join('');}if(entry.type==='tool_completed'){return `<b>${escapeHTML(d.tool||'Tool')}</b> completed. <pre>${escapeHTML(short(JSON.stringify(d.summary||d.result||{}),1600))}</pre>`;}if(entry.type==='coordinator_plan')return `<b>ROOT LLM · ${escapeHTML(d.stage||'planning')} → ${escapeHTML(d.next_agent||'')}</b><p>${escapeHTML(d.execute===false?'L3 skipped':d.objective||'')}</p><p>Skill: ${escapeHTML((d.recommended_skills||[]).map(n=>displaySkillName(n)).join(', ')||'none')}</p><p>${escapeHTML(d.reason||'')}</p>`;if(entry.type==='incident_classified'){const c=d.classification||{};return `<b>ENISA:</b> ${escapeHTML(c.incident_class||'')} ${escapeHTML(c.incident_subtype||'')}<p>${escapeHTML(c.assessment_state||'')} · ${escapeHTML((c.telemetry_domains||[]).join(', '))}</p>`;}if(entry.type==='coordinator_fallback')return `<b>ROOT LLM Failed · Deterministic Fallback</b><p>${escapeHTML(d.stage||'')} · ${escapeHTML(d.error||'')}</p>`;if(entry.type==='case_failed'){return `<b>Run failed:</b> ${escapeHTML(d.error)}`;}if(entry.type==='skill_selected')return `Selected <b>${escapeHTML(displaySkillName(d.skill,d.source))}</b> — ${escapeHTML(d.reason)} <span class="trace-meta">(${escapeHTML(d.source)})</span>`;if(entry.type==='skill_loaded')return `Loaded <b>${escapeHTML(displaySkillName(d.skill,d.source))}</b> as guidance (${escapeHTML(d.body_chars)} chars). No scripts executed.`;return escapeHTML(short(JSON.stringify(d),500));}
function renderTrace(){let trace=state.trace.filter(x=>state.channel==='all'||(state.channel==='tools'?(x.type.startsWith('tool_')||x.type==='fact_recorded'||x.type==='agent_tool_requests'):state.channel==='activity'?x.type!=='agent_message':x.agent===state.channel));const el=$('timeline');if(!trace.length){el.innerHTML='<div class="empty-state"><span class="empty-symbol">◎</span><strong>No matching activity</strong><p>Run a case or change the filter.</p></div>';return;}el.innerHTML=trace.slice(-350).map(x=>`<div class="trace-row" data-agent="${escapeHTML(x.agent||'root')}"><div class="trace-column"><span class="trace-circle">${escapeHTML((x.agent||'•').slice(0,2))}</span><span class="trace-line"></span></div><div class="trace-body"><div class="trace-heading"><strong>${escapeHTML((x.agent||'ROOT')+' · '+x.type.replaceAll('_',' '))}</strong><small>${escapeHTML(formatKstClock(x.created_at))}</small></div><div class="trace-note">${formatDetail(x)}</div></div></div>`).join('');el.scrollTop=el.scrollHeight;$('recentActivity').innerHTML=state.trace.slice(-4).reverse().map(e=>`<div class="activity-item"><span class="trace-circle">${escapeHTML((e.agent||'•').slice(0,2))}</span><div><b>${escapeHTML(e.type.replaceAll('_',' '))}</b><br><small>${escapeHTML(e.agent||'Coordinator')}</small></div><span class="activity-time">${escapeHTML(formatKstClock(e.created_at))}</span></div>`).join('');}
function renderFacts(facts){const el=$('factLedger');if(!el)return;$('factCount').textContent=String(facts.length)+'건';el.innerHTML=facts.length?facts.slice(0,100).map(f=>`<div class="fact-entry"><b>${escapeHTML(f.id)}</b> <span class="tag">${escapeHTML(f.agent)} · ${escapeHTML(f.tool_name)}</span><p>${escapeHTML(f.fact?.evidence_id||f.id)} · ${escapeHTML(short(JSON.stringify(f.fact?.summary||f.fact?.result_summary||{}),320))}${f.fact?.signals?.length?` · Signals: ${escapeHTML(f.fact.signals.join(', '))}`:''}</p><small>${escapeHTML(f.fact?.caveat||'Tool result only, not verified compromise')}</small></div>`).join(''):'<div class="muted">No recorded Facts.</div>';}
async function loadFacts(runId){try{const facts=await api('/api/runs/'+encodeURIComponent(runId)+'/facts');renderFacts(facts);}catch(e){toast('Fact 원장 조회 실패: '+e.message);}}
function renderFindings(items){const el=$('findingLedger');if(!el)return;
 $('findingCount').textContent=String(items.length)+'건';
 el.innerHTML=items.length?items.map(f=>`<div class="finding-entry"><b>${escapeHTML(f.title)}</b>
  <span class="tag">${escapeHTML(f.severity)} · ${escapeHTML(f.confidence)} confidence</span>
  <small>${escapeHTML(f.agent)} · ${escapeHTML(f.status)} · Evidence: ${escapeHTML((f.evidence_refs||[]).join(', '))} · Contributions: ${f.contribution_count||1}</small>
  <div>${escapeHTML(f.rationale)}</div>${(f.revisions||[]).length>1?`<details><summary>${f.revisions.length} role contributions · expand history</summary>${f.revisions.map(r=>`<p><strong>${escapeHTML(r.agent)}</strong> (${escapeHTML(r.confidence)}) — ${escapeHTML(r.rationale)}</p>`).join('')}</details>`:''}<small>ATT&CK (hypothesis): ${escapeHTML((f.attack_techniques||[]).join(', ')||'not mapped')}
  ${(f.attack_candidate_assessments||[]).map(x=>` · ${escapeHTML(x.id)}: ${escapeHTML(x.mapping_confidence||'unknown')} confidence, adversarial use ${escapeHTML(x.adversarial_use||'not verified')}`).join('')}</small>
  </div>`).join(''):
 '<div class="muted">No Finding is recorded. This does not prove that no anomaly exists.</div>';
}
async function loadFindings(runId){try{renderFindings(await api('/api/runs/'+encodeURIComponent(runId)+'/findings'));}catch(e){toast(e.message);}}
// Only persisted executions are shown; INGEST normalization is separate from L1/L2 analyzers.
function renderRunActivity(m){
 const levels=['L1','L2','L3'];
 const skills=m.skills||[],tools=m.tools||[];
 const rows=(items, agent)=>items.filter(x=>x.agent===agent);
 const labels=(items,kind)=>items.length?items.map(x=>`<span class="tag">${escapeHTML(kind==='skill'?displaySkillName(x.skill_name):x.tool_name)}${kind==='tool'?` · ${escapeHTML(x.status)}`:''}</span>`).join(' '):'<span class="muted">No usage records</span>';
 $('runSkills').innerHTML=levels.map(role=>`<div class="usage-role"><strong>${role}</strong><div>${labels(rows(skills,role),'skill')}</div></div>`).join('');
 $('runTools').innerHTML=`<div class="usage-role"><strong>INGEST · Normalization</strong><div>${labels(rows(tools,'INGEST'),'tool')}</div></div>`+
  (rows(tools,'ROOT').length?`<div class="usage-role"><strong>ROOT · Previous Run Records</strong><div>${labels(rows(tools,'ROOT'),'tool')}</div></div>`:'')+
  levels.map(role=>`<div class="usage-role"><strong>${role}</strong><div>${labels(rows(tools,role),'tool')}</div></div>`).join('');
}
async function loadMetrics(runId){try{const m=await api('/api/runs/'+encodeURIComponent(runId)+'/metrics');
 renderRunActivity(m);
 $('runMetrics').innerHTML=`<b>${escapeHTML(m.run.status.toUpperCase())}</b> · Total ${formatDurationSec(m.run.elapsed_ms)} · ${escapeHTML(m.run.engine)}<div>${m.agents.map(a=>`${escapeHTML(a.level)}: ${formatDurationSec(a.elapsed_ms)} (${escapeHTML(a.status)})`).join(' · ')}</div><div>Tools ${m.tools.length} · Facts ${m.fact_count} · Unique Findings ${m.finding_count} · Contributions ${m.finding_revision_count??'—'}</div>
 <div>${(m.model_calls||[]).map(x=>`${escapeHTML(x.agent)} ${escapeHTML(x.phase)} inference: ${formatDurationSec(x.elapsed_ms)} (${escapeHTML(x.model)}; ${escapeHTML(x.status)})${x.latency_checkpoints_ms?.first_model_content!=null?` · First SSE content ${formatDurationSec(x.latency_checkpoints_ms.first_model_content)}`:''}`).join(' · ')}</div>
 <div>${(m.tools||[]).filter(x=>x.elapsed_ms!==null && x.elapsed_ms!==undefined).map(x=>`${escapeHTML(x.tool_name)}: ${formatDurationSec(x.elapsed_ms)}`).join(' · ')}</div>`;
 }catch(e){$('runMetrics').textContent='성능 정보 조회 실패: '+e.message;renderRunActivity({skills:[],tools:[]});}}
async function beginRun(){
 let payload;try{payload=JSON.parse($('eventJson').value);if(!payload||typeof payload!=='object'||Array.isArray(payload))throw new Error('JSON 객체를 입력하세요.');}
 catch(e){toast('JSON 입력 오류: '+e.message);return;}
 const button=$('createRunBtn');button.disabled=true;button.textContent='실행 중...';
 try{
   // UI always creates a fresh case; existing cases are view-only in the deployment UI.
   const c=await api('/api/cases',{method:'POST',body:JSON.stringify({payload})});
   state.caseId=c.id;state.casePayload=payload;
   const engine=document.querySelector('input[name="engine"]:checked').value;
   const run=await api('/api/cases/'+encodeURIComponent(c.id)+'/run',{method:'POST',body:JSON.stringify({
     engine,run_mode:$('modePicker').value,level:null,
     enable_ioc_lookup:false,escalate_l3:false,tool_mode:$('toolMode').value,
     model:null,adaptive_policy:'conservative',allow_model_fallback:false,fallback_model:null,max_model_calls:10
   })});
   state.runId=run.run_id;updateReportButton('running');state.trace=[];renderFacts([]);renderFindings([]);renderRunActivity({skills:[],tools:[]});
   $('runMetrics').textContent='분석 진행 중...';state.channel='all';
   document.querySelectorAll('.chip[data-channel]').forEach(c=>c.classList.toggle('active',c.dataset.channel==='all'));
   $('runIdText').textContent=run.run_id;$('traceStatus').textContent='실행 중';$('statRun').textContent='실행 중';$('runModeText').textContent=engine;
   renderTrace();await refreshCases();section('cases');attachStream(c.id,run.run_id);await refreshActiveRuns();
   toast(engine==='demo'?'모의 분석을 시작했습니다.':'Docker Agent 분석을 시작했습니다.');
 }catch(e){toast(e.message);}finally{button.disabled=false;button.textContent='새 분석 실행';}
}
function attachStream(caseId,runId,since=0){if(state.stream)state.stream.close();const es=new EventSource(`/api/cases/${encodeURIComponent(caseId)}/stream?run_id=${encodeURIComponent(runId)}&since=${Number(since)||0}`);state.stream=es;es.addEventListener('message',e=>{try{let v=JSON.parse(e.data);if(!state.trace.find(x=>x.id===v.id)){state.trace.push(v);renderTrace();}}catch(_){}});es.addEventListener('end',async e=>{es.close();if(state.stream===es)state.stream=null;if(state.runId!==runId)return;let data={};try{data=JSON.parse(e.data);}catch(_){}$('traceStatus').textContent=String(data.status||'ended').toUpperCase();updateReportButton(data.status);$('statRun').textContent=String(data.status||'ended').toUpperCase();await refreshCases();await loadFacts(runId);await loadFindings(runId);await loadMetrics(runId);if(data.status==='failed')toast('분석이 실패했습니다. 마지막 실행 로그를 확인하세요.');if(data.status==='cancelled')toast('선택한 분석이 중단됐습니다. 이전 분석 결과는 유지됩니다.');await refreshActiveRuns();});es.onerror=()=>{es.close();state.stream=null;toast('실시간 연결이 종료됐습니다. 케이스 이력에서 다시 조회하세요.');};}
async function loadSkills(more=false){try{if(!more)state.skillOffset=0;const params=new URLSearchParams({query:$('skillSearch').value,level:$('skillLevel').value,limit:'100',offset:String(state.skillOffset)});if($('skillEnabled').value)params.set('enabled',$('skillEnabled').value);const rows=await api('/api/skills?'+params);const el=$('skillList');const items=rows.map(s=>`<div class="skill-entry" data-skill="${escapeHTML(s.name)}"><strong>${escapeHTML(displaySkillName(s.name,s.source))}</strong><p>${escapeHTML(short(s.description,105))}</p><span class="tag ${s.enabled?'enabled-badge':''}">${s.enabled?'사용':'미사용'}</span><span class="tag">${escapeHTML(s.source.toUpperCase())}</span></div>`).join('');if(more){el.insertAdjacentHTML('beforeend',items);}else{el.innerHTML=items||'<div class="muted inset">검색된 Skill이 없습니다.</div>';}state.skillOffset+=rows.length;$('skillMoreBtn').classList.toggle('hidden',rows.length<100);el.querySelectorAll('[data-skill]').forEach(x=>x.onclick=()=>openSkill(x.dataset.skill));}catch(e){toast(e.message);}}
async function openSkill(name){try{const s=await api('/api/skills/'+encodeURIComponent(name));state.skill=s;document.querySelectorAll('.skill-entry').forEach(x=>x.classList.toggle('selected',x.dataset.skill===name));$('skillDetail').innerHTML=`<h3>${escapeHTML(displaySkillName(s.name,s.source))}</h3><p>${escapeHTML(s.description)}</p><div class="tag">${escapeHTML(s.source)} ${escapeHTML(s.source_commit?.slice(0,12)||'local')}</div><div class="toggles"><label><input type="checkbox" id="skillOn" ${s.enabled?'checked':''}> 에이전트에서 사용</label><div class="level-checks">${['L1','L2','L3'].map(l=>`<label><input type="checkbox" class="levelCheck" value="${l}" ${s.allowed_levels.includes(l)?'checked':''}> ${l}</label>`).join('')}</div></div><button class="primary" id="skillSaveBtn">적용 정책 저장</button><p>Skill 원본 (읽기 전용)</p><div class="skill-body">${escapeHTML(s.body||'')}</div>`;$('skillSaveBtn').onclick=saveSkill;}catch(e){toast(e.message);}}
async function saveSkill(){if(!state.skill)return;try{const levels=Array.from(document.querySelectorAll('.levelCheck:checked')).map(e=>e.value);await api('/api/skills/'+encodeURIComponent(state.skill.name)+'/policy',{method:'PATCH',headers:tokenHeader(),body:JSON.stringify({enabled:$('skillOn').checked,allowed_levels:levels})});toast('Skill 적용 정책을 저장했습니다.');await loadSkills();await openSkill(state.skill.name);}catch(e){toast(e.message);}}
async function loadCredentialStatus(){
 const badge=$('credentialBadge');if(!badge)return;
 const provider=$('providerSelect').value;
 if(provider==='ollama'){$('credentialPanel').classList.add('hidden');return;}
 $('credentialPanel').classList.remove('hidden');
 if(!$('adminToken').value.trim()){badge.textContent='관리자 토큰 필요';return;}
 try{const data=await api('/api/settings/credentials',{headers:tokenHeader()});
  const status=data.providers?.[provider]||{};
  badge.textContent=status.configured?(status.source==='web'?'웹 키 등록됨':'환경변수 등록됨'):'API 키 미등록';
  $('credentialHint').textContent=status.source==='web'?'웹 키는 암호화 저장되어 있으며 원문을 다시 볼 수 없습니다.':
    status.source==='environment'?'서버 환경변수의 키를 사용 중입니다. 웹 키를 등록하면 웹 키를 우선합니다.':'API 키를 입력하고 등록하거나, 저장 및 전체 연결 검증을 실행하세요.';
 }catch(e){badge.textContent='조회 실패';toast(e.message);}
}
async function saveProviderKey(){
 const provider=$('providerSelect').value,key=$('providerApiKey').value;
 if(provider==='ollama')return;
 try{
  if(!key.trim())throw new Error('API 키를 입력하세요.');
  await api('/api/settings/credentials/'+provider,{method:'PUT',headers:tokenHeader(),body:JSON.stringify({api_key:key})});
  $('providerApiKey').value='';await loadCredentialStatus();toast(provider+' API 키 등록 완료');
 }catch(e){toast('API 키 등록 실패: '+e.message);}
}
async function deleteProviderKey(){
 const provider=$('providerSelect').value;
 if(provider==='ollama')return;
 if(!window.confirm(provider+'의 웹 등록 키를 삭제하시겠습니까? 기존 .env 키는 변경되지 않습니다.'))return;
 try{await api('/api/settings/credentials/'+provider,{method:'DELETE',headers:tokenHeader()});
  $('providerApiKey').value='';await loadCredentialStatus();toast('웹 등록 키를 삭제했습니다.');
 }catch(e){toast('API 키 삭제 실패: '+e.message);}
}
async function loadSettings(){try{const d=await api('/api/settings/llm');setProviderChoice(d.provider||'gemini');$('ollamaBaseUrl').value=d.ollama_base_url||'http://ollama:11434';$('modelInput').value=d.model;for(const [role,id] of [['ROOT','roleRoot'],['L1','roleL1'],['L2','roleL2'],['L3','roleL3']])$(id).value=d.agent_models?.[role]||'';}catch(e){toast(e.message);}await loadCredentialStatus();await loadModelStatus();try{const tools=await api('/api/tools');$('toolsList').innerHTML=tools.map(t=>`<div class="tool-entry"><div><strong>${escapeHTML(t.name)}</strong><small>${escapeHTML((t.allowed_roles||[]).join(' / '))} · ${t.external_api?'외부 API 승인 필요':'로컬 분석'}</small></div><span class="${t.status.startsWith('implemented')?'status-ok':'status-off'}">${t.status.startsWith('implemented')?'● 사용 가능':t.status==='needs_local_dataset'?'○ ATT&CK 데이터 필요':t.status==='needs_pysigma'?'○ pySigma 설치 필요':'○ 사용 불가'}</span></div>`).join('');}catch(e){toast(e.message);}}
function renderModelStatus(data){
  const status=String(data.status||'not_tested'), runtime=String(data.runtime||'not_checked');
  const badge=$('modelStatusBadge');badge.textContent=displayStatus(status);
  badge.className='tag status-'+status;
  $('statusModel').textContent=data.model||'—';$('statusRuntime').textContent=displayStatus(runtime);
  $('statusUpdated').textContent=data.finished_at?formatKstDateTime(data.finished_at):
    data.started_at?'검증 시작 '+formatKstClock(data.started_at):'—';
  const rows=data.roles||{};
  $('statusRoles').innerHTML=Object.entries(rows).length?Object.entries(rows).map(([role,r])=>
    `<div class="status-role"><div><span class="role-label">${escapeHTML(role)}</span><span class="role-meta">${escapeHTML(r.model||r.note||'')}</span></div><div><strong class="status-${escapeHTML(r.status)}">${escapeHTML(displayStatus(r.status||'unknown'))}</strong>${r.elapsed_ms!==undefined?`<span class="role-meta">${escapeHTML(r.elapsed_ms)} ms</span>`:''}${r.error_type?`<span class="role-meta">${escapeHTML(r.error_type)}</span>`:''}${r.diagnostic?`<span class="role-meta">${escapeHTML(r.diagnostic)}</span>`:''}${r.grounding==='warning'?'<span class="role-meta">근거 형식 점검 필요</span>':''}</div></div>`).join(''):
    `<div class="muted">${escapeHTML(data.message||'아직 모델 검증 이력이 없습니다.')}</div>`;
}
async function loadModelStatus(){if(state.verifyingModels)return;if(!$('adminToken').value.trim()){
    renderModelStatus({status:'not_tested',message:'관리자 토큰을 입력하면 연결 상태를 조회할 수 있습니다.'});return;
  }try{const r=await api('/api/settings/llm/status',{headers:tokenHeader()});renderModelStatus(r);
     if(r.status==='checking')pollModelStatus();}catch(e){renderModelStatus({status:'not_tested',message:'상태 조회 실패: '+e.message});}}
async function pollModelStatus(finalOnly=false){
 const watcher=++state.statusWatch;
 for(let tries=0;tries<420;tries++){
   if(watcher!==state.statusWatch || state.settingsDirty)return null;
   await new Promise(resolve=>setTimeout(resolve,1200));
   try{
     const r=await api('/api/settings/llm/status',{headers:tokenHeader()});
     if(watcher!==state.statusWatch || state.settingsDirty)return null;
     if(!finalOnly || r.status!=='checking')renderModelStatus(r);
     if(r.status!=='checking'){
       const failures=Object.entries(r.roles||{}).filter(([,v])=>v.status==='failed'||v.status==='not_tested')
         .map(([name,v])=>name+(v.error_type?' ('+v.error_type+')':''));
       const problem=failures.length?' 문제 역할: '+failures.join(', '):'';
       $('settingsMessage').textContent=r.status==='connected'?'전체 모델 연결 검증이 완료됐습니다.':
         r.status==='partial'?'검증 완료: 일부 역할의 추론 검증에 실패했습니다.'+problem:
         '모델 검증 실패: Runtime/API 키/모델 ID 및 역할별 상태를 확인하세요.'+problem;
       return r;
     }
   }catch(e){
     $('settingsMessage').textContent='상태 조회 실패: '+e.message;
     throw e;
   }
 }
 $('settingsMessage').textContent='검증 결과를 아직 수신하지 못했습니다. 상태 새로고침으로 확인하세요.';
 return null;
}
async function startModelVerification(all=false){
 const r=await api('/api/settings/llm/verify?verify_all='+String(all),{method:'POST',headers:tokenHeader(),body:'{}'});
 renderModelStatus({status:'checking',model:r.model,runtime:'checking',roles:{},started_at:r.started_at,
     message:'Default와 지정된 ROOT/L1/L2/L3 연결 검증이 끝나면 결과를 표시합니다.'});
 $('settingsMessage').textContent='모델별 연결 검증 진행 중… 모두 끝나면 상태가 자동 갱신됩니다.';
 return await pollModelStatus(true);
}
async function saveSettings(){const button=$('saveSettings');button.disabled=true;$('refreshModelStatus').disabled=true;state.verifyingModels=true;
  try{const provider=$('providerSelect').value,model=$('modelInput').value.trim();if(!model)throw new Error('기본 모델 ID를 입력하세요.');
    const agent_models={};for(const [role,id] of [['ROOT','roleRoot'],['L1','roleL1'],['L2','roleL2'],['L3','roleL3']]){
      if($(id).value.trim())agent_models[role]=$(id).value.trim();}
    if($('providerApiKey').value.trim()) {await api('/api/settings/credentials/'+provider,{method:'PUT',headers:tokenHeader(),body:JSON.stringify({api_key:$('providerApiKey').value})});$('providerApiKey').value='';await loadCredentialStatus();}
    const r=await api('/api/settings/llm',{method:'PUT',headers:tokenHeader(),body:JSON.stringify({provider,model,agent_models,ollama_base_url:$('ollamaBaseUrl').value.trim()||'http://ollama:11434'})});
    $('ollamaBaseUrl').value=r.ollama_base_url||$('ollamaBaseUrl').value;
    state.settingsDirty=false;state.statusWatch++;
    renderModelStatus({status:'not_tested',model:r.provider+'/'+r.model,message:'설정 저장 완료. 실제 추론 연결 검증 준비 중입니다.'});
    $('settingsMessage').textContent='저장 완료. 기본 모델과 지정된 ROOT/L1/L2/L3 모델의 연결을 확인합니다. 실제 API 비용이 발생할 수 있습니다.';
    try{const verified=await startModelVerification(true);if(verified){
      const failed=Object.entries(verified.roles||{}).filter(([,v])=>v.status==='failed'||v.status==='not_tested')
        .map(([name])=>name);
      toast(verified.status==='connected'?'모든 지정 모델의 연결 검증을 완료했습니다.':
        '검증 종료 — '+(failed.length?'문제 역할: '+failed.join(', '):'연결 상태를 확인하세요.'));
    }}
    catch(e){renderModelStatus({status:'not_tested',model:r.provider+'/'+r.model,message:'저장은 완료했지만 연결 검증을 시작하지 못했습니다: '+e.message});
      $('settingsMessage').textContent='저장됐으나 연결은 확인되지 않았습니다: '+e.message;}
  }catch(e){$('settingsMessage').textContent='모델 저장 실패: '+e.message;toast(e.message);}finally{state.verifyingModels=false;button.disabled=false;$('refreshModelStatus').disabled=false;}
}
async function reindexSkills(){try{const r=await api('/api/skills/reindex',{method:'POST',headers:tokenHeader(),body:'{}'});toast(`Skill ${r.indexed_count}개 색인 완료`);await loadLocalSkillNames();await refreshOverview();await loadSkills();}catch(e){toast(e.message);}}

// v0.7: read-only measured metrics and explicitly analyst-curated synthetic labels.
function displayStatus(value){return ({connected:'연결됨',partial:'일부 확인',disconnected:'연결 실패',checking:'검증 중',not_tested:'미검증',stale:'재검증 필요',inherits_default:'기본 모델 상속',unavailable:'사용 불가',not_checked:'확인 전',failed:'실패',completed:'완료',interrupted:'중단',cancelled:'사용자 중지',cancelling:'중지 처리 중',queued:'대기',running:'실행 중',unknown:'알 수 없음'})[String(value||'')]||String(value||'');}
function renderLevelEvaluation(data){
 const level=state.evalLevel;const groups=(data.groups||[]).filter(g=>g.level===level);
 $('evalLevelSummary').innerHTML=groups.length?`<table class="eval-table"><thead><tr><th>모델</th><th>Completed / Total</th><th>중앙값</th><th>P95</th><th>입력/출력 토큰</th><th>평균 토큰 속도</th><th>평균 보고 비용(USD)</th></tr></thead><tbody>${groups.map(g=>`<tr><td>${escapeHTML(g.model)}</td><td>${g.completed} / ${g.runs}</td><td>${formatDurationSec(g.median_ms)}</td><td>${formatDurationSec(g.p95_ms)}</td><td>${g.avg_input_tokens??'—'} / ${g.avg_output_tokens??'—'}</td><td>${g.avg_output_tokens_per_second==null?'—':g.avg_output_tokens_per_second+' token/s'}</td><td>${g.mean_reported_cost_usd??'—'}</td></tr>`).join('')}</tbody></table>`:'<div class="muted inset">이 레벨의 실제 모델 실행 기록이 없습니다.</div>';
 document.querySelectorAll('[data-eval-level]').forEach(b=>b.classList.toggle('active',b.dataset.evalLevel===level));
}
function evalStatus(value){return String(value||'unknown').toUpperCase();}
async function loadEvaluation(){
 try{
   const [summary,cases]=await Promise.all([api('/api/evaluations/summary'),api('/api/cases')]);
   state.evalSummary=summary;renderLevelEvaluation(summary);
   for(const [index,side] of ['Left','Right'].entries()){
     const el=$('eval'+side+'Case');const old=el.value;
     el.innerHTML='<option value="">케이스 선택</option>'+cases.map(c=>`<option value="${escapeHTML(c.id)}">${escapeHTML(c.title)} · ${escapeHTML(c.id)}</option>`).join('');
     const target=old||cases[index]?.id||cases[0]?.id||'';
     if(cases.some(c=>c.id===target))el.value=target;
   }
   await Promise.all(['Left','Right'].map(side=>loadEvalSideCase(side)));
 }catch(e){toast('모델 평가 조회 실패: '+e.message);}
}
async function loadEvalSideCase(side){
 const caseId=$('eval'+side+'Case').value;
 if(!caseId){$('eval'+side+'Result').textContent='케이스를 선택하세요.';return;}
 try{
   if(!state.evalCaseCache[caseId])state.evalCaseCache[caseId]=await api('/api/evaluations/cases/'+encodeURIComponent(caseId));
   renderEvalSide(side);
 }catch(e){$('eval'+side+'Result').textContent='케이스 로드 실패: '+e.message;}
}
function renderEvalSide(side){
 const caseId=$('eval'+side+'Case').value;
 const runs=state.evalCaseCache[caseId]?.runs||[];
 const run=runs.find(r=>r.status==='completed')||runs[0];
 const el=$('eval'+side+'Result');if(!run){el.textContent='실행 이력이 없습니다.';return;}
 const roles=run.roles||[];
 const labels=(items,type)=>items?.length?items.map(x=>`<span class="tag">${escapeHTML(type==='skill'?displaySkillName(x.name):x.name)}${type==='tool'?` · ${escapeHTML(evalStatus(x.status))}`:''}</span>`).join(' '):'<span class="muted">No usage records</span>';
 el.innerHTML=`<div class="compare-run-head"><strong>${escapeHTML(run.run_mode)} · ${escapeHTML(run.engine)}</strong><span class="tag">${escapeHTML(evalStatus(run.status))}</span></div>
 <p class="muted">${escapeHTML(formatKstDateTime(run.started_at))} · 최신 ${run.status==='completed'?'완료':'실행'} 분석</p>
 <div class="compare-kpis"><div><b>${run.total_elapsed_ms==null?'—':formatDurationSec(run.total_elapsed_ms)}</b><small>전체 실행</small></div><div><b>${roles.length}</b><small>Agent 기록</small></div></div>
 <div class="compare-activity"><b>${run.ingest_tools?.length?'INGEST · 공통 정규화':(run.preflight_tools?.length?'ROOT · Previous Run Records':'INGEST · 공통 정규화')}</b><div>${labels(run.ingest_tools?.length?run.ingest_tools:(run.preflight_tools||[]),'tool')}</div></div>
 ${['L1','L2','L3'].map(level=>{
   const r=roles.find(item=>item.level===level);
   return `<div class="compare-role"><div><strong>${level}</strong><span class="tag">${escapeHTML(evalStatus(r?.status||'not_run'))}</span></div>${r?`<p>${escapeHTML(r.model)}</p><div>${formatDurationSec(r.elapsed_ms)} · 증거 인용 ${r.cited_evidence_count??0}건 · Finding 기여 ${r.finding_contributions??0}건</div><small>입력/출력 토큰: ${r.usage?.input_tokens??'—'} / ${r.usage?.output_tokens??'—'} · 보고 비용 $${r.usage?.reported_cost_usd??'—'}</small><div class="compare-activity"><b>Skills</b><div>${labels(r.skills,'skill')}</div><b>Tools</b><div>${labels(r.tools,'tool')}</div></div>`:'<small>이 레벨은 실행되지 않았습니다.</small>'}</div>`;
 }).join('')}
 <p class="muted">서로 다른 케이스의 입력과 조건은 다를 수 있습니다.</p>`;
}
async function loadAttackLibrary(more=false){
 try{
  if(!more){state.attackOffset=0;state.attackItems=[];}
  const p=new URLSearchParams({q:$('attackSearch').value.trim(),tactic:$('attackTactic').value,offset:String(state.attackOffset),limit:'60'});
  const r=await api('/api/attack/techniques?'+p);
  $('attackCatalogStatus').textContent=r.catalog.available?'연결됨':'미설치';
  $('attackCatalogInfo').textContent=r.catalog.available?`Enterprise ATT&CK v${r.catalog.declared_version} · 전체 ${r.catalog.technique_count}개 기법 · 검색 결과 ${r.total}개 · 오프라인 카탈로그`:'ATT&CK 데이터가 없습니다. 프로젝트 폴더에서 python3 scripts/sync_attack.py --version 20.1 명령으로 설치하세요.';
  if(!state.attackTacticsLoaded && r.catalog.available){
    $('attackTactic').innerHTML='<option value="">전체 전술</option>'+(r.tactics||[]).map(t=>`<option value="${escapeHTML(t)}">${escapeHTML(formatAttackTactic(t))}</option>`).join('');
    state.attackTacticsLoaded=true;
  }
  state.attackItems.push(...r.items);state.attackOffset+=r.items.length;
  const list=$('attackList');
  list.innerHTML=state.attackItems.length?state.attackItems.map(t=>`<div class="skill-entry" data-technique="${escapeHTML(t.technique_id)}"><strong>${escapeHTML(t.technique_id)} · ${escapeHTML(t.name)}</strong><p>${escapeHTML(short(t.description,112))}</p><span class="tag">${escapeHTML((t.tactics||[]).length?t.tactics.map(formatAttackTactic).join(', '):'전술 미지정')}</span></div>`).join(''):'<div class="muted inset">표시할 공격기법이 없습니다.</div>';
  $('attackMoreBtn').classList.toggle('hidden',state.attackOffset>=r.total);
  list.querySelectorAll('[data-technique]').forEach(node=>node.onclick=()=>openAttackTechnique(node.dataset.technique));
 }catch(e){$('attackList').textContent='ATT&CK 조회 실패: '+e.message;toast(e.message);}
}
function openAttackTechnique(id){
 const t=state.attackItems.find(t=>t.technique_id===id);if(!t)return;
 document.querySelectorAll('[data-technique]').forEach(node=>node.classList.toggle('selected',node.dataset.technique===id));
 const ref='https://attack.mitre.org/techniques/'+id.replace('.','/')+'/';
 $('attackDetail').innerHTML=`<div class="tag">${escapeHTML(t.technique_id)} · ${t.subtechnique?'하위기법':'공격기법'}</div><h3>${escapeHTML(t.name)}</h3><p><b>전술</b> ${escapeHTML((t.tactics||[]).length?t.tactics.map(formatAttackTactic).join(', '):'전술 미지정')}</p><p><b>마지막 수정</b> ${escapeHTML(t.modified||'미상')}</p><div class="skill-body attack-description">${escapeHTML(t.description||'설명이 없습니다.')}</div><p class="muted">공격기법 메타데이터는 침해사고 발생 사실의 증거가 아닙니다.</p><p><a href="${escapeHTML(ref)}" target="_blank" rel="noopener noreferrer">MITRE 공식 기법 설명 ↗</a></p>`;
}
function setSampleChoice(value){
 $('samplePicker').value=value;
 document.querySelectorAll('input[name="sample_case"]').forEach(r=>{r.checked=(r.value===value);});
}
function setProviderChoice(value){
 $('providerSelect').value=value;
 document.querySelectorAll('input[name="model_provider"]').forEach(r=>r.checked=(r.value===value));
 $('ollamaEndpointField').classList.toggle('hidden',value!=='ollama');
 if($('providerApiKey')){$('providerApiKey').value='';loadCredentialStatus();}
 if(value==='openrouter' && (!$('modelInput').value.trim() || $('modelInput').value.trim()==='gemini-3.1-flash-lite')) $('modelInput').placeholder='qwen/qwen3.8-flash';
 else if(value!=='openrouter') $('modelInput').placeholder='gemini-3.1-flash-lite';
}
function markSettingsDirty(){state.settingsDirty=true;state.statusWatch++;
 renderModelStatus({status:'stale',message:'저장되지 않은 변경사항이 있습니다. 저장 및 검증을 실행하세요.'});}
async function boot(){
 restoreAdminToken();
 document.querySelectorAll('[data-section]').forEach(b=>b.addEventListener('click',()=>section(b.dataset.section)));
 $('newCaseBtn').onclick=()=>{section('cases');selectCaseTab('analyze');};
 $('caseTabAnalyze').onclick=()=>selectCaseTab('analyze');
 $('caseTabManage').onclick=()=>selectCaseTab('manage');
 $('caseManageSearch').addEventListener('input',()=>{state.manageOffset=0;loadManagedCases();});
 $('caseManagePrev').onclick=()=>{state.manageOffset=Math.max(0,state.manageOffset-state.manageLimit);loadManagedCases();};
 $('caseManageNext').onclick=()=>{state.manageOffset+=state.manageLimit;loadManagedCases();};
 $('saveApiKeyBtn').onclick=saveProviderKey;
 $('deleteApiKeyBtn').onclick=deleteProviderKey;
 $('refreshApiKeysBtn').onclick=loadCredentialStatus;
 $('samplePicker').onchange=async e=>{
  const selection=e.target.value;setSampleChoice(selection);if(!selection)return;if(state.stream){state.stream.close();state.stream=null;}state.caseId=null;state.casePayload=null;state.runId=null;updateReportButton('');
  try{const d=await api('/api/samples/'+encodeURIComponent(e.target.value));$('eventJson').value=JSON.stringify(d,null,2);}catch(ex){toast(ex.message);}
 };
 $('jsonFile').onchange=async e=>{const f=e.target.files[0];if(!f)return;if(f.size>250_000){toast('JSON 파일은 최대 250KB까지 가능합니다.');return;}$('eventJson').value=await f.text();setSampleChoice('');};
 $('eventJson').addEventListener('input',()=>setSampleChoice(''));
 document.querySelectorAll('input[name="sample_case"]').forEach(r=>r.addEventListener('change',()=>{if(r.checked){$('samplePicker').value=r.value;$('samplePicker').dispatchEvent(new Event('change'));}}));
 document.querySelectorAll('input[name="run_mode"]').forEach(r=>r.addEventListener('change',()=>{if(r.checked)$('modePicker').value=r.value;}));
 document.querySelectorAll('input[name="model_provider"]').forEach(r=>r.addEventListener('change',()=>{if(r.checked){setProviderChoice(r.value);markSettingsDirty();}}));
 document.querySelectorAll('input[name="engine"]').forEach(e=>e.addEventListener('change',()=>{const isDemo=document.querySelector('input[name="engine"]:checked').value==='demo';if(isDemo)$('toolMode').value='hybrid';$('toolMode').disabled=isDemo;}));
 $('toolMode').disabled=false;
 $('createRunBtn').onclick=beginRun;
 $('downloadMarkdownBtn').onclick=downloadRunMarkdown;
 $('stopRunBtn').onclick=()=>stopRunById(state.runId);
 document.querySelectorAll('.chip[data-channel]').forEach(b=>b.onclick=()=>{state.channel=b.dataset.channel;document.querySelectorAll('.chip[data-channel]').forEach(c=>c.classList.toggle('active',c===b));renderTrace();});
 $('skillFindBtn').onclick=()=>loadSkills();$('skillMoreBtn').onclick=()=>loadSkills(true);
 $('skillSearch').addEventListener('keydown',e=>{if(e.key==='Enter')loadSkills();});
 $('skillLevel').onchange=loadSkills;$('skillEnabled').onchange=loadSkills;$('reindexBtn').onclick=reindexSkills;
 $('attackSearchBtn').onclick=()=>loadAttackLibrary();$('attackMoreBtn').onclick=()=>loadAttackLibrary(true);
 $('attackSearch').addEventListener('keydown',e=>{if(e.key==='Enter')loadAttackLibrary();});$('attackTactic').onchange=()=>loadAttackLibrary();
 $('saveSettings').onclick=saveSettings;$('refreshModelStatus').onclick=loadModelStatus;
 $('adminToken').addEventListener('input',persistAdminToken);
 $('adminToken').addEventListener('change',()=>{persistAdminToken();loadModelStatus();loadCredentialStatus();});
 $('rememberAdminToken').addEventListener('change',persistAdminToken);
 $('forgetAdminToken').addEventListener('click',forgetAdminToken);
 for(const id of ['modelInput','ollamaBaseUrl','roleRoot','roleL1','roleL2','roleL3'])$(id).addEventListener('input',markSettingsDirty);
 document.querySelectorAll('[data-eval-level]').forEach(b=>b.onclick=()=>{state.evalLevel=b.dataset.evalLevel;if(state.evalSummary)renderLevelEvaluation(state.evalSummary);});
 for(const side of ['Left','Right'])$('eval'+side+'Case').onchange=()=>loadEvalSideCase(side);
 try{const samples=await api('/api/samples');
  const showcase=['portfolio-identity-001','portfolio-exfil-002','portfolio-auth-003'];
  const showcaseNames={'portfolio-identity-001':'01 · Account takeover & lateral access','portfolio-exfil-002':'02 · Suspected data exfiltration','portfolio-auth-003':'03 · Password spraying & success assessment'};
  const option=(name,label)=>`<option value="${escapeHTML(name)}">${escapeHTML(label)}</option>`;
  $('samplePicker').innerHTML='<option value="">직접 입력</option>'+showcase.filter(x=>samples.includes(x)).map(x=>option(x,showcaseNames[x])).join('');
  document.querySelectorAll('input[name="sample_case"]').forEach(r=>{if(r.value)r.disabled=!samples.includes(r.value);});
  const first=showcase.find(x=>samples.includes(x));
  if(first){$('samplePicker').value=first;$('samplePicker').dispatchEvent(new Event('change'));}else{setSampleChoice('');}
 }catch(e){toast(e.message);}await loadLocalSkillNames();await refreshOverview();await loadSettings();await refreshActiveRuns();
 setInterval(refreshActiveRuns,2000);
}
boot();
