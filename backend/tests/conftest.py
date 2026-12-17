"""Isolated Pytest fixtures for Blue Team Security Triage Agent."""

import hashlib
import hmac
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app import models  # noqa: F401
from app.core.config import get_settings
from app.database.session import Base, get_db
from app.main import create_app


def sign_hmac_sha256(body_bytes: bytes, secret: str) -> str:
    """Return 'sha256=<hex>' header value for webhook/ingestion HMAC tests."""
    digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("INCIDENT_REGISTER_EXPORT_DIR", str(tmp_path / "incident_register"))
    monkeypatch.setenv("CHROMA_PERSIST_DIR", str(tmp_path / "chroma_rag"))
    monkeypatch.setenv("ALERT_DRY_RUN", "true")
    monkeypatch.setenv("ALERT_COOLDOWN_MINUTES", "15")
    monkeypatch.setenv("P3_DIGEST_SCHEDULE_ENABLED", "false")
    monkeypatch.setenv("BREAK_GLASS_LIVE_ENABLED", "false")
    monkeypatch.setenv("AUTH_SECRET_KEY", "pytest-jwt-secret-key-for-testing")
    monkeypatch.setenv("BITBUCKET_WEBHOOK_SECRET", "pytest-bitbucket-hmac-secret")
    monkeypatch.setenv("INGEST_API_KEY", "pytest-ingest-api-key")
    monkeypatch.setenv("INGEST_HMAC_SECRET", "pytest-ingest-hmac-secret")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture()
def db_session(tmp_path: Path):
    db_file = tmp_path / "test_blue_team.db"
    test_engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})

    @event.listens_for(test_engine, "connect")
    def _pragmas(dbapi_conn, _rec):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.execute("PRAGMA busy_timeout=5000;")
        cursor.close()

    Base.metadata.create_all(bind=test_engine)
    TestingSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False)
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()
        test_engine.dispose()


@pytest.fixture()
def client(db_session):
    app = create_app()

    def _override_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def manager_headers(client):
    """Register bootstrap Incident Manager operator and return Bearer Authorization headers."""
    reg = client.post(
        "/api/auth/register",
        json={
            "email": "lasya.manager@blueteam.local",
            "full_name": "Lasya Manager",
            "password": "ManagerPassword!99",
        },
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def viewer_headers(client, manager_headers):
    """Register a read-only Viewer operator after bootstrap and return Bearer Authorization headers."""
    assert manager_headers["Authorization"].startswith("Bearer ")
    reg = client.post(
        "/api/auth/register",
        json={
            "email": "observer.viewer@blueteam.local",
            "full_name": "SOC Viewer",
            "password": "ViewerPassword!99",
            "role": "Viewer",
        },
    )
    assert reg.status_code == 201
    assert reg.json()["user"]["role"] == "Viewer"
    token = reg.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
