"""SHADOW X configuration. All settings are environment-driven."""
import os


def _bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


class Settings:
    APP_NAME: str = "SHADOW X"
    APP_TAGLINE: str = "ADVANCED CYBERSECURITY & PENTEST LAB"
    DATABASE_URL: str = os.environ.get("DATABASE_URL", "sqlite:///./shadowx.db")
    SECRET_KEY: str = os.environ.get("SECRET_KEY", "change-me-in-production-please")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.environ.get("ACCESS_TOKEN_EXPIRE_MINUTES", "480"))
    CORS_ORIGINS: list[str] = [
        o.strip() for o in os.environ.get("CORS_ORIGINS", "http://localhost:5173,http://localhost:3000").split(",") if o.strip()
    ]
    RATE_LIMIT_REQUESTS: int = int(os.environ.get("RATE_LIMIT_REQUESTS", "120"))
    RATE_LIMIT_WINDOW_SECONDS: int = int(os.environ.get("RATE_LIMIT_WINDOW_SECONDS", "60"))
    SCAN_RATE_LIMIT: int = int(os.environ.get("SCAN_RATE_LIMIT", "12"))
    SCAN_TIMEOUT_SECONDS: float = float(os.environ.get("SCAN_TIMEOUT_SECONDS", "5"))
    MAX_SCAN_THREADS: int = int(os.environ.get("MAX_SCAN_THREADS", "64"))
    REQUIRE_EXPLICIT_AUTHORIZATION: bool = _bool("REQUIRE_EXPLICIT_AUTHORIZATION", True)
    MISTRAL_API_KEY: str = os.environ.get("MISTRAL_API_KEY", "")
    MISTRAL_API_URL: str = os.environ.get("MISTRAL_API_URL", "https://api.mistral.ai/v1/chat/completions")
    MISTRAL_MODEL: str = os.environ.get("MISTRAL_MODEL", "mistral-small-latest")
    NVD_API_URL: str = os.environ.get("NVD_API_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")


settings = Settings()
