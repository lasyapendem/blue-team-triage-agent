"""Initialize database tables cleanly and migrate new additive SQLite columns safely."""

from sqlalchemy import text
from sqlalchemy.engine import Engine

from app import models  # noqa: F401
from app.database.session import Base, engine


def _ensure_sqlite_columns(active_engine: Engine) -> None:
    if active_engine.dialect.name != "sqlite":
        return
    with active_engine.begin() as conn:
        alert_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(alert_deliveries)")).fetchall()}
        if alert_cols and "dedup_key" not in alert_cols:
            conn.execute(text("ALTER TABLE alert_deliveries ADD COLUMN dedup_key VARCHAR(200)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_alert_deliveries_dedup_key ON alert_deliveries (dedup_key)"))

        triage_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(triage_results)")).fetchall()}
        if triage_cols and "digested_at" not in triage_cols:
            conn.execute(text("ALTER TABLE triage_results ADD COLUMN digested_at DATETIME"))


def init_db(target_engine: Engine | None = None) -> None:
    active_engine = target_engine or engine
    Base.metadata.create_all(bind=active_engine)
    _ensure_sqlite_columns(active_engine)
