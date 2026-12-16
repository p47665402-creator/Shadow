"""SHADOW X API entrypoint."""
import logging
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .config import settings
from .database import SessionLocal, init_db
from .models import User
from .routers import assistant, audit, auth, dashboard, passwords, projects, reports, scans, targets, vulns
from .security import hash_password

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("shadowx")


def _seed_admin() -> None:
    db = SessionLocal()
    try:
        if db.query(User).count() == 0:
            username = os.environ.get("ADMIN_USERNAME", "admin")
            password = os.environ.get("ADMIN_PASSWORD", "ShadowX-ChangeMe1")
            db.add(User(username=username, password_hash=hash_password(password), role="admin"))
            db.commit()
            logger.warning("Seeded initial admin '%s'. Change this password immediately.", username)
    finally:
        db.close()


def create_app() -> FastAPI:
    app = FastAPI(
        title=f"{settings.APP_NAME} API",
        description=f"{settings.APP_NAME} — {settings.APP_TAGLINE}. Authorized security auditing only: every target must be whitelisted on an explicitly authorized project.",
        version="1.0.0",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    for router in (auth.router, projects.router, targets.router, scans.router, vulns.router,
                   passwords.router, reports.router, dashboard.router, assistant.router, audit.router):
        app.include_router(router, prefix="/api")

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok", "app": settings.APP_NAME, "authorization_enforced": settings.REQUIRE_EXPLICIT_AUTHORIZATION}

    init_db()
    _seed_admin()
    return app


app = create_app()
