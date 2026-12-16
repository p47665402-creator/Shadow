"""FastAPI dependencies: authentication, rate limiting, authorization enforcement, audit."""
from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from .config import settings
from .database import get_db
from .models import AuditLog, Project, Target, User
from .security import decode_access_token, rate_limiter
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    limit_ok = rate_limiter.check("api", request.client.host if request.client else "unknown", settings.RATE_LIMIT_REQUESTS, settings.RATE_LIMIT_WINDOW_SECONDS)
    if not limit_ok:
        raise HTTPException(status_code=429, detail="Rate limit exceeded. Slow down.")
    if credentials is None:
        raise HTTPException(status_code=401, detail="Missing bearer token")
    payload = decode_access_token(credentials.credentials)
    if payload is None:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    user = db.get(User, payload.get("uid"))
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail="User not found or inactive")
    return user


def audit(db: Session, action: str, user: User | None, target: str = "", detail: str = "") -> None:
    db.add(AuditLog(user_id=user.id if user else None, action=action, target=target[:256], detail=detail[:4000]))
    db.commit()


def normalize_target(value: str) -> str:
    value = value.strip().lower().rstrip("/")
    if "://" in value:
        from urllib.parse import urlparse

        parsed = urlparse(value)
        value = parsed.hostname or value
    if value.startswith("www."):
        value = value[4:]
    return value


def _target_matches(authorized: str, candidate: str) -> bool:
    if authorized == candidate:
        return True
    if authorized.startswith("*."):
        base = authorized[2:]
        return candidate == base or candidate.endswith("." + base)
    return False


def ensure_authorized_target(db: Session, user: User, project_id: int, raw_target: str) -> Target:
    """Whitelist enforcement: the target must belong to an authorized project owned by the user."""
    if not settings.REQUIRE_EXPLICIT_AUTHORIZATION:
        raise HTTPException(status_code=403, detail="Authorization enforcement is enabled off; refusing to scan")
    project = db.get(Project, project_id)
    if project is None or project.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Project not found")
    if not project.authorized:
        raise HTTPException(
            status_code=403,
            detail=f"Project '{project.name}' has no explicit authorization. Attach a signed authorization reference before scanning.",
        )
    candidate = normalize_target(raw_target)
    for target in project.targets:
        if _target_matches(target.value, candidate):
            return target
    raise HTTPException(
        status_code=403,
        detail=f"Target '{candidate}' is not in the whitelist of authorized targets for this project. Add it first with proof of authorization.",
    )
