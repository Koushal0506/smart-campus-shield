"""Application configuration classes for Smart Campus Shield AI."""

from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

# Load local .env file if present; environment variables already set take precedence.
_SERVER_DIR = Path(__file__).resolve().parent.parent
load_dotenv(_SERVER_DIR / ".env")

_WEAK_SECRET_PLACEHOLDERS = {
    "your-secret-key-here",
    "changeme",
    "change-me",
    "secret",
    "default",
    "dev-secret",
    "test-secret",
    "password",
}


def _as_bool(value: str | None, default: bool = False) -> bool:
    """Parse common truthy environment variable strings."""
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _as_int(value: str | None, default: int) -> int:
    """Parse integer environment variable safely, falling back to default."""
    if value is None or not value.strip():
        return default
    try:
        return int(value.strip())
    except ValueError as exc:
        raise ValueError(f"Expected integer configuration value, got {value!r}") from exc


class BaseConfig:
    """Shared defaults across all environments."""

    SECRET_KEY: str | None = os.environ.get("SECRET_KEY")

    # MongoDB settings
    MONGO_URI: str = os.environ.get("MONGO_URI", "mongodb://localhost:27017/")
    MONGO_DB_NAME: str = os.environ.get("MONGO_DB_NAME", "smart_campus_shield")
    MONGO_SERVER_SELECTION_TIMEOUT_MS: int = _as_int(
        os.environ.get("MONGO_SERVER_SELECTION_TIMEOUT_MS"), 2000
    )

    # Data retention (used for activity TTL index)
    ACTIVITY_RETENTION_DAYS: int = _as_int(
        os.environ.get("ACTIVITY_RETENTION_DAYS"), 30
    )

    # Cookie & CSRF security defaults
    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = "Lax"
    SESSION_COOKIE_SECURE: bool = _as_bool(
        os.environ.get("SESSION_COOKIE_SECURE"), False
    )
    PERMANENT_SESSION_LIFETIME_MINUTES: int = _as_int(
        os.environ.get("SESSION_IDLE_TIMEOUT_MINUTES"), 30
    )
    WTF_CSRF_ENABLED: bool = True

    # Authentication lockout policy
    AUTH_MAX_FAILED_ATTEMPTS: int = _as_int(
        os.environ.get("AUTH_MAX_FAILED_ATTEMPTS"), 5
    )
    AUTH_LOCKOUT_MINUTES: int = _as_int(
        os.environ.get("AUTH_LOCKOUT_MINUTES"), 15
    )

    # Rate limiting defaults
    RATELIMIT_STORAGE_URI: str = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_DEFAULT: str = os.environ.get("RATELIMIT_DEFAULT", "200 per hour;60 per minute")
    RATELIMIT_HEADERS_ENABLED: bool = True

    # Logging
    LOG_DIR: str = os.environ.get("LOG_DIR", str(_SERVER_DIR / "logs"))
    LOG_LEVEL: str = os.environ.get("LOG_LEVEL", "INFO")

    # Timetable uploads & OCR
    UPLOAD_FOLDER: str = os.environ.get("UPLOAD_FOLDER", str(_SERVER_DIR / "uploads"))
    MAX_CONTENT_LENGTH: int = _as_int(os.environ.get("MAX_UPLOAD_BYTES"), 10 * 1024 * 1024)
    OCR_MAX_PDF_PAGES: int = _as_int(os.environ.get("OCR_MAX_PDF_PAGES"), 5)

    # Optional Google Gemini AI provider
    GEMINI_API_KEY: str = os.environ.get("GEMINI_API_KEY", "")
    GEMINI_MODEL: str = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")
    GEMINI_TIMEOUT_SECONDS: int = _as_int(os.environ.get("GEMINI_TIMEOUT_SECONDS"), 10)

    # Optional Groq AI provider
    GROQ_API_KEY: str = os.environ.get("GROQ_API_KEY", "")
    GROQ_MODEL: str = os.environ.get("GROQ_MODEL", "openai/gpt-oss-20b")
    GROQ_TIMEOUT_SECONDS: int = _as_int(os.environ.get("GROQ_TIMEOUT_SECONDS"), 10)
    OCR_TIMEOUT_SECONDS: int = _as_int(os.environ.get("OCR_TIMEOUT_SECONDS"), 60)
    TESSERACT_CMD: str = os.environ.get("TESSERACT_CMD", "")

    # Outbound SMTP Email Notifications
    SMTP_HOST: str = os.environ.get("SMTP_HOST", "")
    SMTP_PORT: int = _as_int(os.environ.get("SMTP_PORT"), 587)
    SMTP_USER: str = os.environ.get("SMTP_USER", "")
    SMTP_PASSWORD: str = os.environ.get("SMTP_PASSWORD", "")
    SMTP_FROM: str = os.environ.get("SMTP_FROM", "")
    SMTP_USE_TLS: bool = _as_bool(os.environ.get("SMTP_USE_TLS"), True)
    SMTP_TIMEOUT_SECONDS: int = _as_int(os.environ.get("SMTP_TIMEOUT_SECONDS"), 15)
    EMAIL_MAX_PER_RECIPIENT_PER_HOUR: int = _as_int(
        os.environ.get("EMAIL_MAX_PER_RECIPIENT_PER_HOUR"), 10
    )
    EMAIL_ESCALATION_MINUTES: int = _as_int(
        os.environ.get("EMAIL_ESCALATION_MINUTES"), 30
    )
    APP_BASE_URL: str = os.environ.get("APP_BASE_URL", "http://127.0.0.1:5000")
    CORS_ALLOWED_ORIGINS: str = os.environ.get("CORS_ALLOWED_ORIGINS", "")

    # Flag used by DB startup ping to decide whether to fail fast
    FAIL_FAST_ON_DB_ERROR: bool = False


class DevelopmentConfig(BaseConfig):
    """Local development configuration."""

    DEBUG: bool = True
    TESTING: bool = False
    # Development-only fallback so local startup works without manual env setup.
    SECRET_KEY: str = os.environ.get("SECRET_KEY") or "dev-only-insecure-key-do-not-use-in-prod"
    LOG_LEVEL: str = os.environ.get("LOG_LEVEL", "DEBUG")


class TestingConfig(BaseConfig):
    """Automated test suite configuration using an isolated test database."""

    DEBUG: bool = False
    TESTING: bool = True
    SECRET_KEY: str = "testing-only-secret-key-minimum-32-chars"
    MONGO_DB_NAME: str = os.environ.get("MONGO_TEST_DB_NAME", "smart_campus_shield_test")
    MONGO_SERVER_SELECTION_TIMEOUT_MS: int = 1000
    WTF_CSRF_ENABLED: bool = False
    RATELIMIT_ENABLED: bool = False


class ProductionConfig(BaseConfig):
    """Production configuration with strict secret and database checks."""

    DEBUG: bool = False
    TESTING: bool = False
    SESSION_COOKIE_SECURE: bool = True
    # Vercel reverse proxy preserves browser Referer host while rewriting Host to Railway;
    # HMAC-signed CSRF tokens remain strictly enforced on all form/POST routes.
    WTF_CSRF_SSL_STRICT: bool = False
    FAIL_FAST_ON_DB_ERROR: bool = True

    @classmethod
    def validate(cls) -> None:
        """Refuse to start if SECRET_KEY is missing, weak, or a known placeholder."""
        secret = (os.environ.get("SECRET_KEY") or "").strip()
        if not secret:
            raise RuntimeError(
                "ProductionConfig requires SECRET_KEY to be set in the environment."
            )
        if secret.lower() in _WEAK_SECRET_PLACEHOLDERS:
            raise RuntimeError(
                "ProductionConfig rejected placeholder SECRET_KEY. Generate a strong random key."
            )
        if len(secret) < 32:
            raise RuntimeError(
                "ProductionConfig requires SECRET_KEY to be at least 32 characters long."
            )
        cls.SECRET_KEY = secret

        mongo_uri = (os.environ.get("MONGO_URI") or "").strip()
        if not mongo_uri:
            raise RuntimeError(
                "ProductionConfig requires MONGO_URI to be set in the environment."
            )
        cls.MONGO_URI = mongo_uri


CONFIG_MAP: dict[str, type[BaseConfig]] = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def resolve_config(config_name: str | None = None) -> type[BaseConfig]:
    """Select and validate the configuration class for the requested environment."""
    env_name = (config_name or os.environ.get("FLASK_ENV") or "development").strip().lower()
    config_cls = CONFIG_MAP.get(env_name)
    if config_cls is None:
        raise ValueError(
            f"Unknown configuration {env_name!r}. Expected one of: {', '.join(CONFIG_MAP)}."
        )
    if config_cls is ProductionConfig:
        ProductionConfig.validate()
    return config_cls
