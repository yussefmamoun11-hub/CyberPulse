import pytest
from pydantic import ValidationError
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import app


def _production_settings(**overrides):
    values = {
        "_env_file": None,
        "APP_ENV": "production",
        "SECRET_KEY": "test-only-" + ("x" * 48),
        "DATABASE_URL": (
            "postgresql+psycopg://cyberpulse:"
            "test-only-random-password@db:5432/cyberpulse_db"
        ),
        "RATE_LIMIT_ENABLED": True,
    }
    values.update(overrides)
    return Settings(**values)


def test_production_accepts_explicit_non_placeholder_secrets():
    settings = _production_settings()
    assert settings.APP_ENV == "production"
    assert settings.RATE_LIMIT_ENABLED is True


@pytest.mark.parametrize(
    "secret",
    [
        "short",
        "REPLACE_WITH_A_LONG_RANDOM_SECRET",
        "change_me_now",
    ],
)
def test_production_rejects_weak_or_sample_signing_keys(secret):
    with pytest.raises(ValidationError, match="SECRET_KEY"):
        _production_settings(SECRET_KEY=secret)


@pytest.mark.parametrize(
    "database_url",
    [
        "postgresql+psycopg://cyberpulse:cyberpulse_password@db:5432/cyberpulse_db",
        "postgresql+psycopg://cyberpulse:REPLACE_WITH_A_UNIQUE_RANDOM_PASSWORD@db:5432/cyberpulse_db",
        "postgresql+psycopg://cyberpulse:short@db:5432/cyberpulse_db",
    ],
)
def test_production_rejects_sample_database_passwords(database_url):
    with pytest.raises(ValidationError, match="DATABASE_URL"):
        _production_settings(DATABASE_URL=database_url)


def test_production_requires_rate_limiting():
    with pytest.raises(ValidationError, match="RATE_LIMIT_ENABLED"):
        _production_settings(RATE_LIMIT_ENABLED=False)


def test_backend_responses_include_security_headers():
    response = TestClient(app).get("/")
    assert response.status_code == 200
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert response.headers["Permissions-Policy"] == (
        "camera=(), microphone=(), geolocation=()"
    )
    assert response.headers["Cache-Control"] == "no-store"
