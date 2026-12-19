from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlmodel import Session

from .database import init_db, engine
from .seed import seed_if_empty
from .ml.inference import load_models
from .routers import auth_router, alerts_router, ml_router, threat_intel_router, chat_router, reports_router

app = FastAPI(title="AI SOC Assistant API", version="1.0.0")

# Allow the frontend (served separately, e.g. http://localhost:8080) to call this API.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],          # tighten this to your frontend's real origin in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup():
    init_db()
    with Session(engine) as session:
        seed_if_empty(session)
    load_models()  # trains Isolation Forest + Random Forest on first run, then loads from disk


@app.get("/")
def root():
    return {"status": "ok", "service": "AI SOC Assistant API"}


app.include_router(auth_router.router)
app.include_router(alerts_router.router)
app.include_router(ml_router.router)
app.include_router(threat_intel_router.router)
app.include_router(chat_router.router)
app.include_router(reports_router.router)
