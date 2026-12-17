"""System health & readiness endpoint."""

from fastapi import APIRouter, Depends
import httpx
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import detect_database_backend, get_db
from app.schemas.common import HealthResponse
from app.services.events import event_bus

router = APIRouter(prefix="/health", tags=["Health"])


def check_ollama_reachable(base_url: str) -> bool:
    try:
        resp = httpx.get(
            f"{base_url.rstrip('/')}/api/tags",
            timeout=httpx.Timeout(connect=0.6, read=1.5, write=1.0, pool=1.0),
        )
        return resp.status_code == 200
    except httpx.HTTPError:
        return False


@router.get("", response_model=HealthResponse)
def health_check(db: Session = Depends(get_db)) -> HealthResponse:
    settings = get_settings()
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    return HealthResponse(
        status="ok" if db_ok else "degraded",
        app_name=settings.app_name,
        database_connected=db_ok,
        database_backend=detect_database_backend(settings.database_url),
        ollama_base_url=settings.ollama_base_url,
        ollama_configured_model=settings.ollama_model,
        ollama_available=check_ollama_reachable(settings.ollama_base_url),
        alert_dry_run=settings.alert_dry_run,
        alert_cooldown_minutes=settings.alert_cooldown_minutes,
        p3_digest_schedule_enabled=settings.p3_digest_schedule_enabled,
        p3_digest_interval_minutes=settings.p3_digest_interval_minutes,
        sse_clients_connected=event_bus.subscriber_count(),
        rbac_enforced=True,
        break_glass_live_enabled=settings.break_glass_live_enabled,
        aws_live_configured=bool(settings.s3_worm_bucket_name),
    )
