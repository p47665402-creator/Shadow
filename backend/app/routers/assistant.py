from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import get_current_user
from ..models import User
from ..schemas import AssistantRequest
from ..services.assistant import answer

router = APIRouter(prefix="/assistant", tags=["assistant"])


@router.post("/ask")
def ask(payload: AssistantRequest, user: User = Depends(get_current_user)):
    return answer(payload.question, payload.context)


@router.get("/status")
def status(user: User = Depends(get_current_user)):
    from ..config import settings

    return {
        "llm_enabled": bool(settings.MISTRAL_API_KEY),
        "mode": "mistral-llm + offline knowledge base" if settings.MISTRAL_API_KEY else "offline knowledge base",
    }
