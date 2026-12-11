
from pydantic_settings import BaseSettings, SettingsConfigDict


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
        "postgresql://cyberpulse:cyberpulse_password@localhost:5432/cyberpulse_db"
    )

    NVD_API_KEY: str | None = None
    GITHUB_TOKEN: str | None = None
    THREAT_INTEL_TIMEOUT_SECONDS: float = 20.0

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        extra="ignore",
    )


settings = Settings()
