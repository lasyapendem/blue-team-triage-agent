"""CLI helper to wait for database readiness and apply Alembic migrations."""

import logging
import time

from sqlalchemy import text

from app.database.init_db import init_db
from app.database.session import engine

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(name)s | %(message)s")
logger = logging.getLogger(__name__)


def main() -> None:
    max_attempts = 15
    for attempt in range(1, max_attempts + 1):
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            break
        except Exception as exc:
            if attempt == max_attempts:
                raise RuntimeError("Database remained unreachable after startup retries.") from exc
            logger.info("Waiting for database (%s/%s): %s", attempt, max_attempts, exc)
            time.sleep(2)

    init_db()
    logger.info("Database migrations are up to date.")


if __name__ == "__main__":
    main()
