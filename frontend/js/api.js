// ===== API CONFIG =====
const API_BASE_URL = "http://127.0.0.1:8000";
const USE_MOCK = false;   // set true to fall back to in-browser mock data, no backend needed

let authToken = localStorage.getItem('soc_token') || null;  // survives page refresh

function authHeaders(extra = {}){
  return authToken ? { "Authorization": `Bearer ${authToken}`, ...extra } : { ...extra };
}

// Wraps fetch() for every authenticated call: if the token is missing or
// invalid, the backend returns 401 or 403 — either way, treat it as "please
// log in again" instead of letting the error go uncaught.
async function authedFetch(url, options = {}){
  const res = await fetch(url, { ...options, headers: authHeaders(options.headers) });
  if(res.status === 401 || res.status === 403) return handleAuthExpired();
  return res;
}

// ===== REAL BACKEND CALLS (used when USE_MOCK = false) =====
async function realLogin(username, password){
  const res = await fetch(`${API_BASE_URL}/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password })
  });
  const data = await res.json();
  if(data.ok){
    authToken = data.token;
    localStorage.setItem('soc_token', authToken);
  }
  return data;   // {ok, token, user} or {ok:false, error}
}

async function realGetAlerts(){
  const res = await authedFetch(`${API_BASE_URL}/alerts`);
  if(!res.ok) throw new Error(`Failed to load alerts (${res.status})`);
  return res.json();
}

async function realGetThreatIntelligence(query){
  const res = await authedFetch(`${API_BASE_URL}/threat-intel?query=${encodeURIComponent(query)}`);
  if(!res.ok) throw new Error(`Threat intel lookup failed (${res.status})`);
  return res.json();
}

async function realGetUserProfile(){
  const res = await authedFetch(`${API_BASE_URL}/auth/me`);
  if(!res.ok) throw new Error(`Failed to load profile (${res.status})`);
  return res.json();
}

async function realSendChatMessage(message, conversationId = "default"){
  const res = await authedFetch(`${API_BASE_URL}/chat`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ conversation_id: conversationId, message })
  });
  if(!res.ok) throw new Error(`Chat request failed (${res.status})`);
  const data = await res.json();
  return data.reply;
}

async function realUpdateAlert(id, patch){
  const res = await authedFetch(`${API_BASE_URL}/alerts/${id}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch)
  });
  if(!res.ok) throw new Error(`Failed to update alert (${res.status})`);
  return res.json();
}

async function realAnalyzeEvent(features){
  const res = await authedFetch(`${API_BASE_URL}/ml/analyze`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(features)
  });
  if(!res.ok) throw new Error(`ML analysis failed (${res.status})`);
  return res.json();
}

async function realGenerateReport(alert){
  // This endpoint returns an actual PDF file, so trigger a real browser download
  // instead of just returning a JSON status.
  const res = await authedFetch(`${API_BASE_URL}/reports/${alert.id}/pdf`);
  if(!res.ok) throw new Error(`Report generation failed (${res.status})`);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = `${alert.id}-report.pdf`; a.click();
  URL.revokeObjectURL(url);
  return { ok: true };
}

// ===== MOCK VERSIONS (used when USE_MOCK = true, no backend required) =====
async function mockLogin(username, password){
  await delay(700);
  if(username === "admin" && password === "admin123"){
    authToken = "mock-jwt-token";
    return {ok:true, token:authToken, user:{name:"Anuradha Gorli", role:"L1 Analyst"}};
  }
  return {ok:false, error:"Invalid credentials"};
}
async function mockGetAlerts(){ await delay(200); return MOCK_ALERTS; }
async function mockGetThreatIntelligence(query){
  await delay(600);
  const malicious = Math.random() > 0.4;
  return {
    query, malicious,
    score: malicious ? rnd(65,98) : rnd(0,15),
    country: pick(["Russia","China","USA","Netherlands","Brazil","Vietnam","Ukraine"]),
    isp: pick(["DigitalOcean LLC","OVH SAS","Hetzner Online","Choopa LLC","Amazon AWS"]),
    category: malicious ? pick(["Botnet C2","Scanner","Malware Host","Spam Source"]) : "Clean",
    detections: malicious ? rnd(8,40) : 0,
    lastSeen: malicious ? `${rnd(1,72)}h ago` : "—",
    sources: ["VirusTotal","AbuseIPDB"]
  };
}
async function mockGetUserProfile(){ await delay(150); return {name:"Anuradha Gorli", role:"L1 Analyst"}; }
async function mockSendChatMessage(message){ await delay(1000 + Math.random()*800); return pick(AI_RESPONSES); }
async function mockUpdateAlert(id, patch){ await delay(300); return {ok:true, id, ...patch}; }
async function mockGenerateReport(alert){ await delay(500); return {ok:true, id:"RPT-"+Date.now()}; }

// ===== PUBLIC API (what app.js actually calls — same names either way) =====
async function apiLogin(username, password){ return USE_MOCK ? mockLogin(username, password) : realLogin(username, password); }
async function apiGetAlerts(){ return USE_MOCK ? mockGetAlerts() : realGetAlerts(); }
async function apiGetThreatIntelligence(query){ return USE_MOCK ? mockGetThreatIntelligence(query) : realGetThreatIntelligence(query); }
async function apiGetUserProfile(){ return USE_MOCK ? mockGetUserProfile() : realGetUserProfile(); }
async function apiSendChatMessage(message, conversationId){ return USE_MOCK ? mockSendChatMessage(message) : realSendChatMessage(message, conversationId); }
async function apiUpdateAlert(id, patch){ return USE_MOCK ? mockUpdateAlert(id, patch) : realUpdateAlert(id, patch); }
async function apiGenerateReport(alert){ return USE_MOCK ? mockGenerateReport(alert) : realGenerateReport(alert); }
async function apiAnalyzeEvent(features){ return realAnalyzeEvent(features); } // real ML only, no mock equivalent

function delay(ms){ return new Promise(r=>setTimeout(r, ms)); }

// If a stored token has expired (backend restarted, or it just timed out),
// clear everything and bounce back to the login screen instead of showing
// a blank dashboard.
function handleAuthExpired(){
  authToken = null;
  localStorage.removeItem('soc_token');
  localStorage.removeItem('soc_auth');
  document.getElementById('app-shell')?.classList.add('hidden');
  document.getElementById('auth-screen')?.classList.remove('hidden');
  document.body.classList.add('auth-locked');
  toast('Your session expired — please log in again.', 'warn');
  throw new Error('AUTH_EXPIRED');
}
