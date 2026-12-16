from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import audit, get_current_user
from ..models import User
from ..schemas import PasswordCheckRequest, PasswordPolicyRequest
from ..services import password_lab

router = APIRouter(prefix="/passwords", tags=["password-lab"])


@router.post("/evaluate")
def evaluate(payload: PasswordCheckRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    result = password_lab.batch_check([p for p in payload.passwords if p])
    audit(db, "password.evaluate", user, detail=f"count={result['total']}")
    return result


@router.post("/hash-comparison")
def hash_comparison(payload: dict, user: User = Depends(get_current_user)):
    sample = str(payload.get("sample", "SHADOW-X-test-string"))[:200]
    return password_lab.compare_hashes(sample)


@router.post("/policy")
def policy(payload: PasswordPolicyRequest, user: User = Depends(get_current_user)):
    return password_lab.generate_policy(
        length=payload.length,
        require_upper=payload.require_upper,
        require_digits=payload.require_digits,
        require_symbols=payload.require_symbols,
    )
