from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url


class Settings(BaseSettings):
    APP_ENV: str = "development"
    APP_HOST: str = "0.0.0.0"
    APP_PORT: int = 8000
    SECRET_KEY: str
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30

    POSTGRES_USER: str = "cyberpulse"
    POSTGRES_PASSWORD: str = "cyberpulse_password"
    POSTGRES_DB: str = "cyberpulse_db"
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432

    DATABASE_URL: str = (
        "postgresql+psycopg://cyberpulse:cyberpulse_password@localhost:5432/cyberpulse_db"
    )

    NVD_API_KEY: str | None = None
    GITHUB_TOKEN: str | None = None
    NLP_SERVICE_URL: str | None = None
    NLP_SERVICE_TIMEOUT_SECONDS: float = 30.0
    NLP_SERVICE_INFERENCE_PATH: str = "/api/v1/infer"
    THREAT_INTEL_TIMEOUT_SECONDS: float = 20.0

    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"
    RATE_LIMIT_REDIS_URL: str | None = None
    RATE_LIMIT_ENABLED: bool = True

    CELERY_TASK_MAX_RETRIES: int = 3
    CELERY_TASK_SOFT_TIME_LIMIT_SECONDS: int = 240
    CELERY_TASK_TIME_LIMIT_SECONDS: int = 300
    CELERY_TASK_RETRY_BACKOFF_MAX_SECONDS: int = 300
    NVD_TASK_SOFT_TIME_LIMIT_SECONDS: int = 1800
    NVD_TASK_TIME_LIMIT_SECONDS: int = 1860

    PROACTIVE_MONITORING_INTERVAL_HOURS: int = 6

    @model_validator(mode="after")
    def validate_production_security(self):
        if self.APP_ENV.strip().lower() in {"production", "prod"}:
            secret = self.SECRET_KEY.strip()
            if len(secret) < 32 or any(
                marker in secret.lower()
                for marker in ("replace_with", "change_me", "changeme", "secret_key")
            ):
                raise ValueError(
                    "Production requires a unique SECRET_KEY of at least 32 characters."
                )

            try:
                database_password = make_url(self.DATABASE_URL).password or ""
            except Exception as exc:
                raise ValueError(
                    "Production DATABASE_URL must be a valid SQLAlchemy database URL."
                ) from exc

            if len(database_password) < 16 or any(
                marker in database_password.lower()
                for marker in (
                    "cyberpulse_password",
                    "replace_with",
                    "change_me",
                    "changeme",
                )
            ):
                raise ValueError(
                    "Production DATABASE_URL must contain a unique password of at least 16 characters."
                )

            if not self.RATE_LIMIT_ENABLED:
                raise ValueError(
                    "RATE_LIMIT_ENABLED must remain true in production."
                )
        return self

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        extra="ignore",
    )


settings = Settings()
