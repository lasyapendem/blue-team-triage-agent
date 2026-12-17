"""SQLAlchemy engine and session management supporting both SQLite WAL and PostgreSQL."""

from collections.abc import Generator
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings


class Base(DeclarativeBase):
    """Shared declarative base for ORM models."""


def normalize_database_url(database_url: str) -> str:
    """Normalize standard postgresql:// URLs to use psycopg v3 driver cleanly."""
    cleaned = database_url.strip()
    if cleaned.startswith("postgres://"):
        return "postgresql+psycopg://" + cleaned[len("postgres://") :]
    if cleaned.startswith("postgresql://"):
        return "postgresql+psycopg://" + cleaned[len("postgresql://") :]
    return cleaned


def detect_database_backend(database_url: str) -> str:
    normalized = normalize_database_url(database_url).lower()
    if normalized.startswith("postgresql"):
        return "postgresql"
    return "sqlite"


def _configure_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON;")
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA busy_timeout=5000;")
    cursor.close()


def build_engine(database_url: str | None = None) -> Engine:
    settings = get_settings()
    settings.ensure_directories()
    url = normalize_database_url(database_url or settings.database_url)
    is_sqlite = url.startswith("sqlite")
    if is_sqlite:
        eng = create_engine(url, connect_args={"check_same_thread": False}, future=True)
        event.listen(eng, "connect", _configure_sqlite_pragmas)
        return eng

    return create_engine(
        url,
        pool_pre_ping=True,
        pool_size=10,
        max_overflow=20,
        future=True,
    )


engine = build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
