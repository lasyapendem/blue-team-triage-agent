"""Background scheduler for automated P3 Slack daily digests."""

import asyncio
from contextlib import suppress
import logging
from typing import Any

from app.core.config import get_settings
from app.database.session import SessionLocal
from app.models.actions import AlertDelivery
from app.services.alerting.dispatcher import send_p3_slack_digest

logger = logging.getLogger(__name__)


def run_scheduled_p3_digest_once(session_factory: Any = SessionLocal) -> AlertDelivery | None:
    """Execute one scheduled P3 Slack digest cycle skipping empty batches."""
    db = session_factory()
    try:
        delivery = send_p3_slack_digest(db, only_unsent=True, skip_if_empty=True)
        if delivery is not None:
            logger.info("Scheduled P3 Slack daily digest executed (status=%s).", delivery.status)
        return delivery
    except Exception as exc:
        logger.exception("Scheduled P3 Slack digest failed: %s", exc)
        db.rollback()
        return None
    finally:
        db.close()


async def p3_digest_scheduler_loop(stop_event: asyncio.Event, session_factory: Any = SessionLocal) -> None:
    """Periodically dispatch unsent P3 findings to Slack on a background asyncio timer."""
    while not stop_event.is_set():
        settings = get_settings()
        interval_seconds = max(1, int(settings.p3_digest_interval_minutes)) * 60
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval_seconds)
            break
        except asyncio.TimeoutError:
            with suppress(Exception):
                await asyncio.to_thread(run_scheduled_p3_digest_once, session_factory)
