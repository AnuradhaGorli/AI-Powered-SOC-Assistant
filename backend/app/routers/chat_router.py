from datetime import datetime
from fastapi import APIRouter, Depends
from sqlmodel import Session

from ..database import get_session
from ..auth import get_current_user
from ..models import User, ChatMessage
from ..schemas import ChatRequest, ChatResponse

router = APIRouter(prefix="/chat", tags=["chat"])

# To use a real model instead of these templates, call an LLM here, e.g.
# the Anthropic API (see docs.claude.com) with the alert context and the
# user's message as the prompt, and return its text response.
TEMPLATES = [
    "This alert indicates a possible brute-force attack against SSH.\n\n"
    "Observed:\n• Multiple failed login attempts\n• Same source IP\n• Short interval between attempts\n\n"
    "Recommended investigation:\n1. Check source reputation\n2. Review authentication logs\n3. Verify affected account",
    "Based on the traffic pattern, this looks like reconnaissance activity. "
    "Recommend blocking the IP at the firewall and monitoring for follow-up exploitation attempts.",
    "The payload signature matches a known SQL injection pattern. Suggest isolating the affected web server "
    "and reviewing the WAF ruleset.",
    "This event correlates with prior alerts from the same source IP, forming a probable attack chain. "
    "I'd escalate this to L2.",
]


@router.post("", response_model=ChatResponse)
def chat(
    payload: ChatRequest,
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    session.add(ChatMessage(
        conversation_id=payload.conversation_id, role="user",
        text=payload.message, timestamp=datetime.utcnow().isoformat(),
    ))

    reply = TEMPLATES[hash(payload.message) % len(TEMPLATES)]

    session.add(ChatMessage(
        conversation_id=payload.conversation_id, role="ai",
        text=reply, timestamp=datetime.utcnow().isoformat(),
    ))
    session.commit()
    return ChatResponse(reply=reply)
