from functools import lru_cache
from pathlib import Path
from typing import List
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT_DIR = Path(__file__).resolve().parents[3]
BACKEND_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Application settings loaded from environment variables and .env files."""

    APP_NAME: str = "SecureCode-AI"
    APP_VERSION: str = "1.0.0"
    API_V1_PREFIX: str = "/api/v1"
    ENVIRONMENT: str = "development"

    # Database
    DATABASE_URL: str = "postgresql+psycopg2://securecode:securecode_password@localhost:5432/securecode_ai"

    # Security / JWT
    JWT_SECRET_KEY: str = "dev-only-insecure-change-me-in-production-64chars-minimum"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # OpenAI & Local Ollama GenAI
    GENAI_PROVIDER: str = "auto"  # auto | ollama | openai | fallback
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3.2"
    OPENAI_API_KEY: str = ""
    OPENAI_MODEL: str = "gpt-4o-mini"
    OPENAI_TIMEOUT_SECONDS: int = 30

    # CORS / URLs
    FRONTEND_URL: str = "http://localhost:5173"
    BACKEND_URL: str = "http://localhost:8000"

    # Storage & Limits
    UPLOAD_MAX_SIZE_MB: int = 25
    UPLOAD_TEMP_DIR: str = str(BACKEND_DIR / "storage" / "uploads")
    REPORTS_DIR: str = str(BACKEND_DIR / "storage" / "reports")

    # Scanner execution
    SCANNER_EXECUTION_MODE: str = "local"  # auto | local | docker
    SCANNER_TIMEOUT_SECONDS: int = 120
    SCANNER_DOCKER_MEMORY: str = "512m"
    SCANNER_DOCKER_CPUS: str = "1.0"

    model_config = SettingsConfigDict(
        env_file=(str(ROOT_DIR / ".env"), str(BACKEND_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @field_validator("ACCESS_TOKEN_EXPIRE_MINUTES")
    @classmethod
    def validate_token_expiry(cls, value: int) -> int:
        if value < 1 or value > 43200:
            raise ValueError("ACCESS_TOKEN_EXPIRE_MINUTES must be between 1 and 43200")
        return value

    @field_validator("UPLOAD_MAX_SIZE_MB")
    @classmethod
    def validate_upload_size(cls, value: int) -> int:
        if value < 1 or value > 200:
            raise ValueError("UPLOAD_MAX_SIZE_MB must be between 1 and 200")
        return value

    @property
    def cors_origins(self) -> List[str]:
        origins = {self.FRONTEND_URL.rstrip("/"), "http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:3000"}
        return sorted(o for o in origins if o)

    def ensure_storage_dirs(self) -> None:
        Path(self.UPLOAD_TEMP_DIR).mkdir(parents=True, exist_ok=True)
        Path(self.REPORTS_DIR).mkdir(parents=True, exist_ok=True)

    def validate_runtime(self) -> None:
        if self.ENVIRONMENT.lower() == "production" and "dev-only-insecure" in self.JWT_SECRET_KEY:
            raise RuntimeError("JWT_SECRET_KEY must be set to a strong secret in production.")


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_storage_dirs()
    return settings
