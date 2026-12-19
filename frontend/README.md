# AI SOC Assistant — Frontend

A dark-theme, cybersecurity-styled frontend prototype for an AI-powered Security Operations Center dashboard.

## How to run
Open `index.html` directly in a browser, or serve the folder locally:
```
python3 -m http.server 8080
```
Then visit `http://localhost:8080`.

## Demo login
- Username: `admin`
- Password: `admin123`

## What's included in this pass
- Login screen with animated network background and demo login
- Sidebar + top bar shell with global search, notifications, live status
- Dashboard: animated KPI cards, 4 Chart.js visualizations, auto-updating live alert feed (pause/resume)
- Alerts page with severity/status filters and a full alert list
- Alert investigation modal: risk score ring, raw log, MITRE mapping, and working actions (Block IP, Isolate Host, Mark False Positive, Escalate, Resolve) with confirmation modals and toast notifications
- AI SOC Assistant chat: conversation history (localStorage), search, typing animation, suggested questions, export to .txt, "ask AI about this alert" handoff from an alert
- MITRE ATT&CK page with searchable technique cards and detail modal
- Threat Intelligence lookup (mock VirusTotal/AbuseIPDB-style results)
- Reports page with per-alert "Generate PDF" (mocked)
- Admin panel: log source status cards, false-positive confidence slider, RBAC permission matrix, SOAR playbook runner
- Profile page with activity stats
- Fully responsive (collapsible sidebar on mobile), toasts, modals, localStorage-persisted login/chat

## Simplified / not yet built
Given the scope of the original spec (12 separate HTML pages, 50+ features), this pass consolidates everything into **one single-page app** (`index.html` + view switching) rather than 12 separate files — same functionality, easier to maintain. Not yet built: log parsing/normalization animation, feature-extraction chip view, Isolation Forest/Random Forest scatter visualizations, event-correlation attack-chain diagram, user management CRUD, real PDF file generation, and JWT session expiry handling. Ask and I'll add any of these next.

## Connecting the real backend
All backend calls are isolated in `js/api.js`. Set `API_BASE_URL` to your FastAPI server and `USE_MOCK = false`, then replace each function body (`apiLogin`, `apiGetAlerts`, `apiGetThreatIntelligence`, `apiSendChatMessage`, `apiUpdateAlert`, `apiGenerateReport`) with a `fetch()` call to the matching endpoint. Mock data lives separately in `js/mockData.js`.

## Browser requirements
Any modern evergreen browser (Chrome, Edge, Firefox, Safari). No build step required.
