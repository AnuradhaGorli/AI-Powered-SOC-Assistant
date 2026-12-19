let alerts = [];
let liveFeedPaused = false;
let liveFeedTimer = null;
let charts = {};
let activeConvoId = null;
let currentIncident = null;

// ===== LOGIN =====
document.getElementById('pw-toggle').onclick = () => {
  const p = document.getElementById('login-pass');
  p.type = p.type === 'password' ? 'text' : 'password';
};

document.getElementById('login-form').onsubmit = async (e) => {
  e.preventDefault();
  const btn = e.target.querySelector('button[type=submit]');
  btn.querySelector('.btn-label').classList.add('hidden');
  btn.querySelector('.spinner').classList.remove('hidden');
  const u = document.getElementById('login-user').value.trim();
  const p = document.getElementById('login-pass').value.trim();
  const res = await apiLogin(u, p);
  btn.querySelector('.btn-label').classList.remove('hidden');
  btn.querySelector('.spinner').classList.add('hidden');
  if(res.ok){
    localStorage.setItem('soc_auth', '1');
    document.body.classList.remove('auth-locked');
    document.getElementById('auth-screen').classList.add('hidden');
    document.getElementById('app-shell').classList.remove('hidden');
    toast('Login successful. Welcome back.', 'ok');
    boot();
  } else {
    document.getElementById('login-error').classList.remove('hidden');
  }
};

// ===== NAV =====
document.querySelectorAll('.nav-item').forEach(btn=>{
  btn.onclick = () => switchView(btn.dataset.view);
});
function switchView(name){
  document.querySelectorAll('.nav-item').forEach(b=>b.classList.toggle('active', b.dataset.view===name));
  document.querySelectorAll('.view').forEach(v=>v.classList.toggle('active', v.id === 'view-'+name));
  document.getElementById('sidebar').classList.remove('open');
}
document.getElementById('sidebar-toggle').onclick = () => document.getElementById('sidebar').classList.toggle('open');

// ===== TOAST =====
function toast(msg, type='ok'){
  const el = document.createElement('div');
  el.className = 'toast' + (type==='warn'?' warn':type==='error'?' error':'');
  el.textContent = (type==='ok'?'✓ ':type==='warn'?'⚠ ':'✕ ') + msg;
  document.getElementById('toast-stack').appendChild(el);
  setTimeout(()=>el.remove(), 3800);
}

// ===== MODAL =====
function openModal(html){
  document.getElementById('modal-box').innerHTML = html;
  document.getElementById('modal-overlay').classList.remove('hidden');
}
function closeModal(){ document.getElementById('modal-overlay').classList.add('hidden'); }
document.getElementById('modal-overlay').addEventListener('click', e=>{ if(e.target.id==='modal-overlay') closeModal(); });

// ===== BOOT =====
async function boot(){
  try{
    alerts = await apiGetAlerts();
    renderKPIs();
    renderCharts();
    renderAlertTable('all');
    startLiveFeed();
    renderMitre();
    renderAdmin();
    renderReports();
    loadConvos();
    renderIngestion();
    renderML();
    document.getElementById('nav-alert-count').textContent = alerts.filter(a=>a.status!=='Resolved').length;
  } catch(err){
    if(err.message !== 'AUTH_EXPIRED'){
      console.error('Failed to load dashboard:', err);
      toast('Could not reach the backend. Is it still running?', 'error');
    }
  }
}

// ===== LOG INGESTION =====
function renderIngestion(){
  document.getElementById('ingest-sources').innerHTML = SOURCE_LIST.map(s=>`
    <div class="source-card">
      <span><span class="dot ${s.status==='Connected'?'green':'red'}"></span> ${s.name} — ${s.logs.toLocaleString()} logs received</span>
      <span><button class="btn btn-ghost btn-sm" onclick="toast('Showing recent logs for ${s.name}.')">View Logs</button>
      <button class="btn btn-ghost btn-sm" onclick="toast('${s.name} configuration saved.')">Configure</button></span>
    </div>`).join('');
}
document.getElementById('parse-btn').onclick = () => {
  const raw = MOCK_ALERTS[0].rawLog;
  document.getElementById('parse-raw').textContent = raw;
  document.getElementById('parse-norm').textContent = '';
  setTimeout(()=>{
    document.getElementById('parse-norm').textContent =
`Timestamp: ${new Date().toISOString()}
Source IP: ${rndIp()}
Method: GET
Endpoint: /login
Status Code: 401
Event Type: Authentication Failure`;
    renderFeatureChips();
  }, 650);
};
function renderFeatureChips(){
  const feats = ['IP Address','Port','Protocol','User Agent','Login Frequency','Geo-location','Request Frequency','Auth Pattern','Payload Size'];
  const el = document.getElementById('feature-chips');
  el.innerHTML = feats.map((f,i)=>`<span class="f-chip" style="animation-delay:${i*80}ms">${f}</span>`).join('');
}

// ===== ML DETECTION =====
function renderML(){
  const normal = Array.from({length:40}, ()=>({x:rnd(0,100), y:rnd(0,100)}));
  const anomalies = Array.from({length:6}, ()=>({x:rnd(70,100), y:rnd(70,100)}));
  new Chart(document.getElementById('chartIsolation'), {
    type:'scatter',
    data:{datasets:[
      {label:'Normal', data:normal, backgroundColor:'#00D9FF'},
      {label:'Anomaly', data:anomalies, backgroundColor:'#FF3B4E'}
    ]},
    options:{plugins:{legend:{labels:{color:'#7C93AC',font:{size:10}}}}, scales:{x:{ticks:{color:'#7C93AC'},grid:{color:'rgba(0,217,255,.06)'}},y:{ticks:{color:'#7C93AC'},grid:{color:'rgba(0,217,255,.06)'}}}}
  });
  new Chart(document.getElementById('chartRandomForest'), {
    type:'bar',
    data:{labels:['Brute Force','SQLi','XSS','Malware','DDoS','Phishing','Port Scan'],
      datasets:[{data:[92,88,81,95,77,84,69], backgroundColor:'#8B5CF6'}]},
    options:{indexAxis:'y', plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#7C93AC'},grid:{color:'rgba(0,217,255,.06)'}},y:{ticks:{color:'#7C93AC'},grid:{display:false}}}}
  });
  document.getElementById('chain-flow').innerHTML = [
    'Suspicious Login','Multiple Failed Logins','Successful Login','Privilege Escalation','Data Access'
  ].map((step,i,arr)=>`<div class="chain-node${i===arr.length-1?' flag':''}">${step}</div>${i<arr.length-1?'<div class="chain-arrow">↓</div>':''}`).join('') +
    '<div class="chain-node flag" style="margin-top:6px">⚠ Possible Attack Chain Detected</div>';
}
document.getElementById('analyze-event-btn').onclick = () => toast('Event analyzed — classified as Suspicious (94% confidence).');

// ===== ACCOUNT SETTINGS =====
document.getElementById('pw-form').onsubmit = (e) => {
  e.preventDefault();
  const cur = document.getElementById('pw-current').value;
  const n = document.getElementById('pw-new').value;
  const c = document.getElementById('pw-confirm').value;
  const err = document.getElementById('pw-error');
  err.classList.add('hidden');
  if(n.length < 8){ err.textContent='New password must be at least 8 characters.'; err.classList.remove('hidden'); return; }
  if(n !== c){ err.textContent='New password and confirmation do not match.'; err.classList.remove('hidden'); return; }
  if(!cur){ err.textContent='Enter your current password.'; err.classList.remove('hidden'); return; }
  e.target.reset();
  toast('Password updated successfully.');
};

// ===== DASHBOARD KPIs =====
function renderKPIs(){
  const counts = {Critical:0,High:0,Medium:0,Low:0};
  alerts.forEach(a=>counts[a.severity]++);
  const kpis = [
    {label:'Total Alerts', value: alerts.length, cls:'cyan'},
    {label:'Critical', value: counts.Critical, cls:'crit'},
    {label:'High', value: counts.High, cls:'high'},
    {label:'Medium', value: counts.Medium, cls:'med'},
    {label:'Low', value: counts.Low, cls:'low'},
    {label:'Threats Detected', value: 37, cls:'cyan'},
    {label:'False Positives', value: 12, cls:'med'},
    {label:'Avg Response', value: '8 min', cls:'low'}
  ];
  const grid = document.getElementById('kpi-grid');
  grid.innerHTML = kpis.map(k=>`
    <div class="kpi-card ${k.cls}">
      <div class="kpi-label">${k.label}</div>
      <div class="kpi-value" data-target="${typeof k.value==='number'?k.value:''}">${typeof k.value==='number'?0:k.value}</div>
    </div>`).join('');
  grid.querySelectorAll('.kpi-value[data-target]').forEach(el=>{
    const target = parseInt(el.dataset.target); if(!target) return;
    let cur=0; const step = Math.ceil(target/30);
    const iv = setInterval(()=>{ cur+=step; if(cur>=target){cur=target;clearInterval(iv);} el.textContent=cur; }, 25);
  });
}

// ===== CHARTS =====
function renderCharts(){
  const ctxOpts = {
    plugins:{legend:{labels:{color:'#7C93AC', font:{size:10}}}},
    scales:{x:{ticks:{color:'#7C93AC'},grid:{color:'rgba(0,217,255,.06)'}},y:{ticks:{color:'#7C93AC'},grid:{color:'rgba(0,217,255,.06)'}}}
  };
  charts.trend = new Chart(document.getElementById('chartTrend'), {
    type:'line',
    data:{labels:['00','04','08','12','16','20','24'], datasets:[{label:'Alerts', data:[8,5,14,22,18,27,15], borderColor:'#00D9FF', backgroundColor:'rgba(0,217,255,.12)', tension:.35, fill:true}]},
    options:{...ctxOpts, responsive:true}
  });
  const sevCounts = {Critical:0,High:0,Medium:0,Low:0};
  alerts.forEach(a=>sevCounts[a.severity]++);
  charts.sev = new Chart(document.getElementById('chartSeverity'), {
    type:'doughnut',
    data:{labels:Object.keys(sevCounts), datasets:[{data:Object.values(sevCounts), backgroundColor:['#FF3B4E','#FF8A00','#FFD43B','#21D07A'], borderWidth:0}]},
    options:{plugins:{legend:{labels:{color:'#7C93AC',font:{size:10}}}}}
  });
  const typeCounts = {};
  alerts.forEach(a=>typeCounts[a.title]=(typeCounts[a.title]||0)+1);
  charts.attack = new Chart(document.getElementById('chartAttack'), {
    type:'bar',
    data:{labels:Object.keys(typeCounts), datasets:[{data:Object.values(typeCounts), backgroundColor:'#8B5CF6'}]},
    options:{...ctxOpts, plugins:{legend:{display:false}}}
  });
  charts.sources = new Chart(document.getElementById('chartSources'), {
    type:'bar',
    data:{labels:['RU','CN','US','NL','BR','VN'], datasets:[{data:[42,38,20,15,12,9], backgroundColor:'#00D9FF'}]},
    options:{...ctxOpts, indexAxis:'y', plugins:{legend:{display:false}}}
  });
}

// ===== LIVE FEED =====
function startLiveFeed(){
  renderFeed();
  liveFeedTimer = setInterval(()=>{
    if(liveFeedPaused) return;
    const a = genAlert();
    a.time = 'just now';
    alerts.unshift(a);
    renderFeed();
    document.getElementById('nav-alert-count').textContent = alerts.filter(x=>x.status!=='Resolved').length;
    document.getElementById('dash-updated').textContent = 'Last updated: just now';
  }, 6000);
}
document.getElementById('feed-toggle').onclick = (e) => {
  liveFeedPaused = !liveFeedPaused;
  e.target.textContent = liveFeedPaused ? '▶ Resume Feed' : '⏸ Pause Feed';
};
function renderFeed(){
  const list = alerts.slice(0,10);
  document.getElementById('live-feed').innerHTML = list.map(a=>`
    <div class="feed-item">
      <span class="sev-tag ${a.severity}">${a.severity}</span>
      <span><strong>${a.title}</strong><br><span class="feed-src">${a.sourceIp} → ${a.destIp} · ${a.time}</span></span>
      <span class="status-pill ${a.status}">${a.status}</span>
      <button class="btn btn-ghost btn-sm" onclick="openAlertDetail('${a.id}')">Investigate</button>
    </div>`).join('');
}

// ===== ALERTS TABLE =====
document.querySelectorAll('#alert-filters .chip').forEach(c=>{
  c.onclick = () => {
    document.querySelectorAll('#alert-filters .chip').forEach(x=>x.classList.remove('active'));
    c.classList.add('active');
    renderAlertTable(c.dataset.f);
  };
});
function renderAlertTable(filter){
  let list = alerts;
  if(filter && filter!=='all'){
    list = alerts.filter(a => a.severity===filter || a.status===filter);
  }
  list = list.slice(0,30);
  const head = `<div class="alert-row alert-head"><div>Severity</div><div>Alert</div><div>Source</div><div>Time</div><div>Status</div></div>`;
  document.getElementById('alert-table').innerHTML = head + list.map(a=>`
    <div class="alert-row" onclick="openAlertDetail('${a.id}')">
      <span class="sev-tag ${a.severity}">${a.severity}</span>
      <div><div class="title">${a.title}</div><div class="sub">${a.id}</div></div>
      <div class="sub">${a.sourceIp}</div>
      <div class="sub">${a.time}</div>
      <span class="status-pill ${a.status}">${a.status}</span>
    </div>`).join('');
}

// ===== ALERT DETAIL / INVESTIGATION =====
function openAlertDetail(id){
  const a = alerts.find(x=>x.id===id);
  if(!a) return;
  currentIncident = a;
  const ringColor = a.riskScore>=80?'var(--critical)':a.riskScore>=60?'var(--high)':a.riskScore>=40?'var(--medium)':'var(--low)';
  openModal(`
    <h2>${a.title}</h2>
    <p class="muted">${a.id} · ${a.time}</p>
    <div style="display:flex;gap:18px;align-items:center;margin-top:14px;flex-wrap:wrap">
      <div class="risk-ring" style="border:6px solid ${ringColor};box-shadow:0 0 18px ${ringColor}55">
        <strong>${a.riskScore}</strong><span>/ 100</span>
      </div>
      <div class="detail-grid" style="flex:1">
        <div><span>Severity</span>${a.severity}</div>
        <div><span>Status</span>${a.status}</div>
        <div><span>Source IP</span>${a.sourceIp}</div>
        <div><span>Destination</span>${a.destIp}</div>
        <div><span>Protocol</span>${a.protocol}</div>
        <div><span>Confidence</span>${a.confidence}%</div>
        <div><span>MITRE Technique</span>${a.mitre}</div>
      </div>
    </div>
    <div class="log-box">${a.rawLog}</div>
    <div class="action-row">
      <button class="btn btn-danger btn-sm" onclick="confirmAction('Block IP','Block ${a.sourceIp} at the firewall?', ()=>doAlertAction('${a.id}','block'))">Block IP</button>
      <button class="btn btn-danger btn-sm" onclick="confirmAction('Isolate Host','Isolate host ${a.destIp} from the network?', ()=>doAlertAction('${a.id}','isolate'))">Isolate Host</button>
      <button class="btn btn-ghost btn-sm" onclick="doAlertAction('${a.id}','fp')">Mark False Positive</button>
      <button class="btn btn-ghost btn-sm" onclick="doAlertAction('${a.id}','escalate')">Escalate</button>
      <button class="btn btn-ghost btn-sm" onclick="doAlertAction('${a.id}','resolve')">Resolve</button>
      <button class="btn btn-ghost btn-sm" onclick="askAiAboutIncident('${a.id}')">Ask AI Assistant</button>
    </div>
    <div class="modal-actions"><button class="btn btn-ghost" onclick="closeModal()">Close</button></div>
  `);
}
function confirmAction(title, msg, onConfirm){
  openModal(`
    <h2>${title}</h2><p class="muted" style="margin-top:8px">${msg}</p>
    <div class="modal-actions">
      <button class="btn btn-ghost" onclick="openAlertDetail(currentIncident.id)">Cancel</button>
      <button class="btn btn-danger" id="confirm-yes">Confirm</button>
    </div>`);
  document.getElementById('confirm-yes').onclick = () => { onConfirm(); closeModal(); };
}
async function doAlertAction(id, action){
  const a = alerts.find(x=>x.id===id);
  const map = {block:'Blocked', isolate:'Isolated', fp:'Resolved', escalate:'Escalated', resolve:'Resolved'};
  a.status = map[action] || a.status;
  await apiUpdateAlert(id, {status:a.status});
  renderAlertTable(document.querySelector('#alert-filters .chip.active')?.dataset.f || 'all');
  renderFeed(); renderKPIs();
  document.getElementById('nav-alert-count').textContent = alerts.filter(x=>x.status!=='Resolved').length;
  const msgs = {block:'IP blocked successfully.', isolate:'Host isolated successfully.', fp:'Marked as false positive.', escalate:'Alert escalated.', resolve:'Alert resolved.'};
  toast(msgs[action]);
}

// ===== AI ASSISTANT =====
function loadConvos(){
  let convos = JSON.parse(localStorage.getItem('soc_convos') || 'null');
  if(!convos){
    convos = [
      {id:'c1', title:'Brute Force Investigation', date:'Today', messages:[{role:'ai', text:AI_RESPONSES[0]}]},
      {id:'c2', title:'Malware Detection', date:'Yesterday', messages:[{role:'ai', text:AI_RESPONSES[2]}]},
      {id:'c3', title:'Suspicious Login', date:'12 Apr', messages:[{role:'ai', text:AI_RESPONSES[1]}]}
    ];
    localStorage.setItem('soc_convos', JSON.stringify(convos));
  }
  renderConvoList(convos);
  activeConvoId = convos[0].id;
  renderChat();
}
function getConvos(){ return JSON.parse(localStorage.getItem('soc_convos')||'[]'); }
function saveConvos(c){ localStorage.setItem('soc_convos', JSON.stringify(c)); }
function renderConvoList(convos){
  document.getElementById('convo-list').innerHTML = convos.map(c=>`
    <div class="convo-item ${c.id===activeConvoId?'active':''}" onclick="selectConvo('${c.id}')">${c.title}<span>${c.date}</span></div>`).join('');
}
function selectConvo(id){ activeConvoId = id; renderConvoList(getConvos()); renderChat(); }
document.getElementById('new-convo').onclick = () => {
  const convos = getConvos();
  const nc = {id:'c'+Date.now(), title:'New Investigation', date:'Today', messages:[]};
  convos.unshift(nc); saveConvos(convos); activeConvoId = nc.id;
  renderConvoList(convos); renderChat();
};
document.getElementById('convo-search').oninput = (e)=>{
  const q = e.target.value.toLowerCase();
  renderConvoList(getConvos().filter(c=>c.title.toLowerCase().includes(q)));
};
function renderChat(){
  const convos = getConvos();
  const c = convos.find(x=>x.id===activeConvoId);
  const win = document.getElementById('chat-window');
  win.innerHTML = (c?.messages||[]).map(m=>`<div class="msg ${m.role==='ai'?'ai':'user'}">${m.role==='ai'?'🤖 ':''}${escapeHtml(m.text)}</div>`).join('');
  win.scrollTop = win.scrollHeight;
  document.getElementById('suggested-qs').innerHTML = ['Explain this alert','What should I check first?','Is this a known attack pattern?'].map(q=>`<span class="sq-chip" onclick="askSuggested('${q}')">${q}</span>`).join('');
  document.getElementById('incident-context').textContent = currentIncident ? `${currentIncident.title}\n${currentIncident.id} · ${currentIncident.severity}\nSource: ${currentIncident.sourceIp}\nMITRE: ${currentIncident.mitre}` : 'No active investigation. Ask about an alert or open one from Alerts.';
}
function escapeHtml(s){ return s.replace(/[&<>]/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c])); }
function askSuggested(q){ document.getElementById('chat-input').value = q; document.getElementById('chat-form').requestSubmit(); }
function askAiAboutIncident(id){
  currentIncident = alerts.find(a=>a.id===id);
  switchView('assistant');
  closeModal();
  document.getElementById('chat-input').value = `Explain alert ${id} (${currentIncident.title}) in simple terms`;
  document.getElementById('chat-form').requestSubmit();
}
document.getElementById('chat-form').onsubmit = async (e)=>{
  e.preventDefault();
  const input = document.getElementById('chat-input');
  const text = input.value.trim();
  if(!text) return;
  input.value = '';
  const convos = getConvos();
  let c = convos.find(x=>x.id===activeConvoId);
  if(!c){ c = {id:'c'+Date.now(), title:text.slice(0,28), date:'Today', messages:[]}; convos.unshift(c); activeConvoId=c.id; }
  c.messages.push({role:'user', text});
  saveConvos(convos); renderChat();
  const win = document.getElementById('chat-window');
  const typingEl = document.createElement('div');
  typingEl.className = 'typing'; typingEl.innerHTML = '<span></span><span></span><span></span>';
  win.appendChild(typingEl); win.scrollTop = win.scrollHeight;
  const reply = await apiSendChatMessage(text);
  typingEl.remove();
  const convos2 = getConvos();
  const c2 = convos2.find(x=>x.id===activeConvoId);
  c2.messages.push({role:'ai', text:reply});
  saveConvos(convos2); renderChat();
};
document.getElementById('clear-chat').onclick = ()=>{
  const convos = getConvos();
  const c = convos.find(x=>x.id===activeConvoId);
  if(c){ c.messages = []; saveConvos(convos); renderChat(); }
};
document.getElementById('export-chat').onclick = ()=>{
  const c = getConvos().find(x=>x.id===activeConvoId);
  const text = (c?.messages||[]).map(m=>`[${m.role.toUpperCase()}] ${m.text}`).join('\n\n');
  const blob = new Blob([text], {type:'text/plain'});
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = (c?.title||'chat')+'.txt'; a.click();
  toast('Conversation exported.');
};

// ===== MITRE =====
function renderMitre(list){
  const data = list || MITRE_DATA;
  document.getElementById('mitre-grid').innerHTML = data.map(t=>`
    <div class="mitre-card" onclick="showMitreDetail('${t.id}')">
      <div class="tid">${t.id}</div><div class="tname">${t.name}</div><div class="ttactic">${t.tactic}</div>
    </div>`).join('');
}
document.getElementById('mitre-search').oninput = (e)=>{
  const q = e.target.value.toLowerCase();
  renderMitre(MITRE_DATA.filter(t=>t.id.toLowerCase().includes(q)||t.name.toLowerCase().includes(q)||t.tactic.toLowerCase().includes(q)));
};
function showMitreDetail(id){
  const t = MITRE_DATA.find(x=>x.id===id);
  openModal(`<h2>${t.id} — ${t.name}</h2><p class="muted" style="margin-top:6px">Tactic: ${t.tactic}</p>
    <p style="margin-top:12px;font-size:.85rem;line-height:1.6;color:var(--text-dim)">This technique is mapped to related alerts in the SOC. Analysts use this reference to align detections with the ATT&CK framework and inform response playbooks.</p>
    <div class="modal-actions"><button class="btn btn-ghost" onclick="closeModal()">Close</button></div>`);
}

// ===== THREAT INTEL =====
document.getElementById('intel-btn').onclick = async ()=>{
  const q = document.getElementById('intel-input').value.trim();
  if(!q) return;
  document.getElementById('intel-result').innerHTML = '<p class="muted">Analyzing…</p>';
  const r = await apiGetThreatIntelligence(q);
  document.getElementById('intel-result').innerHTML = `
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:12px">
      <span class="sev-tag ${r.malicious?'Critical':'Low'}">${r.malicious?'Malicious':'Clean'}</span>
      <strong>${r.query}</strong>
    </div>
    <div class="intel-grid">
      <div class="intel-stat"><span>Malicious Score</span><strong>${r.score}/100</strong></div>
      <div class="intel-stat"><span>Country</span><strong>${r.country}</strong></div>
      <div class="intel-stat"><span>ISP</span><strong>${r.isp}</strong></div>
      <div class="intel-stat"><span>Category</span><strong>${r.category}</strong></div>
      <div class="intel-stat"><span>Detections</span><strong>${r.detections}</strong></div>
      <div class="intel-stat"><span>Last Seen</span><strong>${r.lastSeen}</strong></div>
    </div>
    <p class="muted" style="margin-top:10px">Sources: ${r.sources.join(', ')}</p>`;
};

// ===== REPORTS =====
function renderReports(){
  const reports = alerts.filter(a=>a.status==='Resolved').slice(0,8);
  document.getElementById('report-list').innerHTML = (reports.length?reports:alerts.slice(0,5)).map(a=>`
    <div class="report-item">
      <div><strong>${a.title}</strong><div class="muted">${a.id} · ${a.severity} · ${a.time}</div></div>
      <button class="btn btn-primary btn-sm" onclick="generateReport('${a.id}')">Generate PDF</button>
    </div>`).join('');
}
async function generateReport(id){
  const a = alerts.find(x=>x.id===id);
  await apiGenerateReport(a);
  toast('Report generated successfully.');
}

// ===== ADMIN =====
function renderAdmin(){
  document.getElementById('source-cards').innerHTML = SOURCE_LIST.map(s=>`
    <div class="source-card"><span><span class="dot ${s.status==='Connected'?'green':'red'}"></span> ${s.name}</span><span class="muted">${s.logs.toLocaleString()} logs</span></div>`).join('');
  document.getElementById('rbac-table').innerHTML = `<div class="rbac-row"><div>Feature</div><div>Admin</div><div>Mgr</div><div>L2</div><div>L1</div><div>View</div></div>` +
    RBAC.map(r=>`<div class="rbac-row"><div>${r.feat}</div><div>${r.Admin}</div><div>${r.Manager}</div><div>${r.L2}</div><div>${r.L1}</div><div>${r.Viewer}</div></div>`).join('');
  document.getElementById('soar-list').innerHTML = SOAR_PLAYBOOKS.map(p=>`
    <div class="soar-item"><span>${p.name}<br><span class="muted">Last run: ${p.last}</span></span><button class="btn btn-ghost btn-sm" onclick="runPlaybook('${p.name}')">Run</button></div>`).join('');
}
function runPlaybook(name){ toast(`Playbook "${name}" executed successfully.`); }

document.getElementById('fp-slider').oninput = (e)=>{
  document.getElementById('fp-value').textContent = e.target.value + '%';
  document.getElementById('fp-count').textContent = Math.max(1, Math.round((100-e.target.value)/4));
};

// ===== NOTIF =====
document.getElementById('notif-btn').onclick = ()=>{
  openModal(`<h2>Notifications</h2><div style="margin-top:12px;display:flex;flex-direction:column;gap:8px">
    <div class="report-item"><span>⚠ New critical alert detected</span></div>
    <div class="report-item"><span>✓ Report generated successfully</span></div>
    <div class="report-item"><span>✓ IP 192.168.1.10 blocked</span></div>
  </div><div class="modal-actions"><button class="btn btn-ghost" onclick="closeModal()">Close</button></div>`);
};

// ===== GLOBAL SEARCH =====
document.getElementById('global-search').addEventListener('keydown', (e)=>{
  if(e.key==='Enter'){
    const q = e.target.value.trim();
    if(!q) return;
    switchView('alerts');
    const match = alerts.find(a=>a.sourceIp.includes(q)||a.title.toLowerCase().includes(q.toLowerCase())||a.id.includes(q));
    if(match) openAlertDetail(match.id); else toast('No matching results.', 'warn');
  }
});

// ===== PERSIST LOGIN =====
if(localStorage.getItem('soc_auth')==='1' && (USE_MOCK || localStorage.getItem('soc_token'))){
  document.body.classList.remove('auth-locked');
  document.getElementById('auth-screen').classList.add('hidden');
  document.getElementById('app-shell').classList.remove('hidden');
  boot();
}
