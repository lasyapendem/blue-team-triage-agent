"""FastAPI entrypoint for Blue Team Security Triage Agent (Part 1)."""

from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.router import api_router
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.database.init_db import init_db

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)
    settings.ensure_directories()
    init_db()
    logger.info("Started %s (alert_dry_run=%s, break_glass_live=%s)", settings.app_name, settings.alert_dry_run, settings.break_glass_live_enabled)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    application = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description="Blue Team Security Triage Agent: ASFF/EventBridge ingestion, Context Store enrichment, deterministic P1/P2/P3 scoring, alerting, guarded SSM Break-glass, and WORM Incident Register.",
        lifespan=lifespan,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    application.include_router(api_router)
    return application


app = create_app()
