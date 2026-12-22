import os
from pathlib import Path
import tempfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Configure test environment before importing app modules
_TEST_TMP = Path(tempfile.mkdtemp(prefix="securecode_test_"))
os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_TMP / 'test.db'}"
os.environ["JWT_SECRET_KEY"] = "test-jwt-secret-key-securecode-ai-32chars"
os.environ["OPENAI_API_KEY"] = ""
os.environ["UPLOAD_TEMP_DIR"] = str(_TEST_TMP / "uploads")
os.environ["REPORTS_DIR"] = str(_TEST_TMP / "reports")
os.environ["SCANNER_EXECUTION_MODE"] = "local"

from app.core.config import get_settings  # noqa: E402

get_settings.cache_clear()

from app.database.base import Base  # noqa: E402
from app.database.connection import get_db  # noqa: E402
from app.main import create_app  # noqa: E402


@pytest.fixture(scope="function")
def db_session():
    db_file = _TEST_TMP / "unit_test.db"
    if db_file.exists():
        db_file.unlink()
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture(scope="function")
def client(db_session):
    app = create_app()

    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def register_and_login(client: TestClient, email: str, password: str = "StrongPass123!", full_name: str = "Test Analyst") -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/register",
        json={"full_name": full_name, "email": email, "password": password},
    )
    assert res.status_code == 201, res.text
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
