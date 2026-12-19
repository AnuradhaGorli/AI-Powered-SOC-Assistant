from fastapi import APIRouter, Depends
from sqlmodel import Session, select

from ..database import get_session
from ..models import User
from ..auth import verify_password, create_access_token, get_current_user
from ..schemas import LoginRequest, TokenResponse

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, session: Session = Depends(get_session)):
    user = session.exec(select(User).where(User.username == payload.username)).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        return TokenResponse(ok=False, error="Invalid credentials")

    token = create_access_token({"sub": user.username})
    return TokenResponse(
        ok=True,
        token=token,
        user={"name": user.full_name, "role": user.role},
    )


@router.get("/me")
def me(current_user: User = Depends(get_current_user)):
    return {"name": current_user.full_name, "role": current_user.role, "username": current_user.username}
