from typing import Optional
from sqlmodel import SQLModel, Field


class User(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    username: str = Field(unique=True, index=True)
    hashed_password: str
    full_name: str = "Analyst"
    role: str = "L1 Analyst"


class Alert(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    alert_ref: str = Field(index=True)          # e.g. "ALT-4590", matches frontend id
    title: str
    severity: str                                # Critical / High / Medium / Low
    source_ip: str
    dest_ip: str
    protocol: str
    status: str = "Open"                         # Open / Investigating / Escalated / Resolved
    confidence: int = 0
    risk_score: int = 0
    mitre: str = ""
    raw_log: str = ""
    timestamp: str = ""

    # ML feature fields used for scoring (kept simple/interpretable)
    login_attempts: int = 0
    request_frequency: int = 0
    payload_size: int = 0
    session_duration: int = 0
    failed_ratio: float = 0.0


class ChatMessage(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    conversation_id: str = Field(index=True)
    role: str                                     # "user" or "ai"
    text: str
    timestamp: str = ""
