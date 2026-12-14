"""External webhook receivers (Bitbucket Pipelines CI/CD deploy events)."""

from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db
from app.schemas.context import BitbucketWebhookPayload, DeployWindowRead
from app.services.context_store import record_bitbucket_webhook

router = APIRouter(prefix="/webhooks", tags=["Webhooks"])


@router.post("/bitbucket", response_model=DeployWindowRead, status_code=201)
def receive_bitbucket_webhook(
    payload: BitbucketWebhookPayload,
    x_webhook_secret: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> DeployWindowRead:
    """Record live or simulated Bitbucket Pipeline deploy status into the Context Store."""
    settings = get_settings()
    if settings.bitbucket_webhook_secret and x_webhook_secret != settings.bitbucket_webhook_secret:
        raise HTTPException(status_code=401, detail="Invalid Bitbucket webhook secret.")
    window = record_bitbucket_webhook(db, payload)
    return DeployWindowRead.model_validate(window)
