"""Initialize database tables via Alembic migrations with legacy SQLite auto-onboarding."""

import logging

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

from app import models  # noqa: F401
from app.core.config import BACKEND_DIR, get_settings
from app.database.session import Base, engine, normalize_database_url

logger = logging.getLogger(__name__)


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


def get_alembic_config(database_url: str | None = None) -> Config:
    ini_path = BACKEND_DIR / "alembic.ini"
    cfg = Config(str(ini_path))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic").replace("%", "%%"))
    resolved_url = normalize_database_url(database_url or get_settings().database_url)
    cfg.attributes["database_url"] = resolved_url
    return cfg


def init_db(target_engine: Engine | None = None) -> None:
    """Apply Alembic migrations on app engine, or bootstrap explicit test engines cleanly."""
    if target_engine is not None:
        Base.metadata.create_all(bind=target_engine)
        _ensure_sqlite_columns(target_engine)
        return

    ini_path = BACKEND_DIR / "alembic.ini"
    if not ini_path.exists():
        Base.metadata.create_all(bind=engine)
        _ensure_sqlite_columns(engine)
        return

    existing_tables = set(inspect(engine).get_table_names())
    cfg = get_alembic_config()

    if "security_findings" in existing_tables and "alembic_version" not in existing_tables:
        # Onboard pre-Alembic local SQLite databases cleanly without dropping data
        _ensure_sqlite_columns(engine)
        command.stamp(cfg, "head")
        logger.info("Stamped pre-existing database onto Alembic revision head.")
        return

    command.upgrade(cfg, "head")
