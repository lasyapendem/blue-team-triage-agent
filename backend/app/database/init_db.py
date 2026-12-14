"""Initialize database tables cleanly."""

from sqlalchemy.engine import Engine

from app import models  # noqa: F401
from app.database.session import Base, engine


def init_db(target_engine: Engine | None = None) -> None:
    Base.metadata.create_all(bind=target_engine or engine)
