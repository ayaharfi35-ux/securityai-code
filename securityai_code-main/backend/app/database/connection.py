from collections.abc import Generator
from importlib.util import find_spec
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings


def normalize_database_url(url: str) -> str:
    """Fall back to pure-Python pg8000 driver if psycopg2 is unavailable (e.g., 32-bit Windows Python)."""
    if url.startswith("postgresql+psycopg2://") and find_spec("psycopg2") is None and find_spec("pg8000") is not None:
        return url.replace("postgresql+psycopg2://", "postgresql+pg8000://", 1)
    if url.startswith("postgresql://") and find_spec("psycopg2") is None and find_spec("pg8000") is not None:
        return url.replace("postgresql://", "postgresql+pg8000://", 1)
    return url


def _build_engine():
    settings = get_settings()
    db_url = normalize_database_url(settings.DATABASE_URL)
    connect_args = {}
    if db_url.startswith("sqlite"):
        connect_args = {"check_same_thread": False}
    return create_engine(
        db_url,
        pool_pre_ping=True,
        connect_args=connect_args,
    )


engine = _build_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db() -> Generator[Session, None, None]:
    """Yield a database session per request and close it safely."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
