# AI SOC Assistant — Backend (FastAPI + scikit-learn)

A Python backend for the AI SOC Assistant frontend: JWT auth, a SQLite database of
alerts, and two real machine-learning models (Isolation Forest for anomaly detection,
Random Forest for attack-type classification), trained on synthetic SOC event data
and included pre-trained in `app/models_store/`.

## 1. Requirements
- Python 3.10+
- pip

## 2. Setup
```bash
cd backend
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## 3. Run it
```bash
uvicorn app.main:app --reload --port 8000
```
On first startup the app will:
- create `soc.db` (SQLite) automatically — **no manual database setup needed**
- seed a demo user (`admin` / `admin123`) and 40 mock alerts
- load the pre-trained ML models from `app/models_store/` (or train them fresh if that folder is missing)

Visit `http://127.0.0.1:8000/docs` for interactive Swagger docs of every endpoint.

## 4. Connect it to the frontend
In the frontend's `js/api.js`:
```js
const API_BASE_URL = "http://127.0.0.1:8000";
const USE_MOCK = false;
```
Then replace each mock function body with a real `fetch()` call, e.g.:
```js
async function apiLogin(username, password){
  const res = await fetch(`${API_BASE_URL}/auth/login`, {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({username, password})
  });
  return res.json();
}
```
Do the same pattern for `apiGetAlerts`, `apiUpdateAlert`, `apiGetThreatIntelligence`,
`apiSendChatMessage`, and `apiGenerateReport` — each has a matching endpoint below.
Store the returned `token` (e.g. in a variable or `sessionStorage`) and send it as
`Authorization: Bearer <token>` on every request after login.

## 5. API reference

| Method | Endpoint | Auth? | Purpose |
|---|---|---|---|
| POST | `/auth/login` | No | Log in, returns JWT + user info |
| GET | `/auth/me` | Yes | Current logged-in user |
| GET | `/alerts` | Yes | List alerts (optional `?severity=` / `?status_filter=`) |
| PATCH | `/alerts/{id}` | Yes | Update an alert's status (block/resolve/escalate/etc.) |
| POST | `/alerts/{id}/rescan` | Yes | Re-run ML models against a stored alert |
| POST | `/ml/analyze` | Yes | Run Isolation Forest + Random Forest on raw event features |
| GET | `/threat-intel?query=` | Yes | IP/domain reputation lookup (mock — see below to go live) |
| POST | `/chat` | Yes | AI assistant reply (template-based — see below to go live) |
| GET | `/reports/{id}/pdf` | Yes | Download a real generated PDF incident report |

All protected routes expect header: `Authorization: Bearer <token>`.

## 6. How the ML actually works
`app/ml/train.py` generates ~2,100 synthetic SOC events across 7 classes (Normal,
Brute Force, SQL Injection, XSS, DDoS, Port Scan, Phishing) using 5 features
(login attempts, request frequency, payload size, session duration, failed-login
ratio) with distributions shaped to resemble each attack type, then trains:
- **Isolation Forest** (unsupervised) on the scaled features, for detecting anomalies
  that don't match any known pattern
- **Random Forest** (supervised, 300 trees) to classify events into one of the 7
  known categories — this scored **~95% test accuracy** on held-out synthetic data

To retrain from scratch (e.g. after changing the synthetic data generator):
```bash
python -m app.ml.train
```
To use **real** log data instead of synthetic: replace `build_dataset()` in
`app/ml/train.py` with a function that loads your labeled historical alerts
(same 5 feature columns + a `label` column) and re-run training.

## 7. Going from mock to real integrations
- **Threat intel**: `app/routers/threat_intel_router.py` has commented instructions
  for swapping in real VirusTotal / AbuseIPDB API calls (needs free API keys).
- **AI chat**: `app/routers/chat_router.py` currently returns template responses.
  Swap in a real LLM call (e.g. the Anthropic API) using the alert context as the prompt.
- **Reports**: `app/routers/reports_router.py` already generates **real PDF files**
  with `reportlab` — no mocking needed there.

## 8. Project structure
```
backend/
├── app/
│   ├── main.py            FastAPI app, CORS, startup (seeds DB, loads ML models)
│   ├── database.py        SQLite engine/session
│   ├── models.py           SQLModel tables: User, Alert, ChatMessage
│   ├── schemas.py          Pydantic request/response shapes
│   ├── auth.py             JWT + bcrypt password hashing
│   ├── seed.py              Demo user + mock alert seeding
│   ├── ml/
│   │   ├── train.py         Synthetic data + trains Isolation Forest & Random Forest
│   │   └── inference.py    Loads models, scores incoming events
│   ├── models_store/        Pre-trained .joblib model files (included, ready to use)
│   └── routers/             auth, alerts, ml, threat-intel, chat, reports
├── requirements.txt
└── README.md
```
