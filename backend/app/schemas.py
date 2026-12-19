from typing import Optional, List
from pydantic import BaseModel


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    ok: bool
    token: Optional[str] = None
    user: Optional[dict] = None
    error: Optional[str] = None


class AlertOut(BaseModel):
    id: str
    title: str
    severity: str
    sourceIp: str
    destIp: str
    protocol: str
    status: str
    confidence: int
    riskScore: int
    time: str
    mitre: str
    rawLog: str


class AlertUpdate(BaseModel):
    status: str


class EventFeatures(BaseModel):
    login_attempts: int = 0
    request_frequency: int = 0
    payload_size: int = 0
    session_duration: int = 0
    failed_ratio: float = 0.0


class ChatRequest(BaseModel):
    conversation_id: str
    message: str


class ChatResponse(BaseModel):
    reply: str


class ThreatIntelResult(BaseModel):
    query: str
    malicious: bool
    score: int
    country: str
    isp: str
    category: str
    detections: int
    lastSeen: str
    sources: List[str]
