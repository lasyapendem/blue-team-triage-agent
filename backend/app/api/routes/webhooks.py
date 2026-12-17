"""External webhook receivers (Bitbucket Pipelines CI/CD deploy events)."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import require_bitbucket_webhook_auth
from app.database.session import get_db
from app.schemas.context import BitbucketWebhookPayload, DeployWindowRead
from app.services.context_store import record_bitbucket_webhook

router = APIRouter(prefix="/webhooks", tags=["Webhooks"])


@router.post("/bitbucket", response_model=DeployWindowRead, status_code=201)
def receive_bitbucket_webhook(
    payload: BitbucketWebhookPayload,
    _caller: str = Depends(require_bitbucket_webhook_auth),
    db: Session = Depends(get_db),
) -> DeployWindowRead:
    """Record live or simulated Bitbucket Pipeline deploy status into the Context Store."""
    window = record_bitbucket_webhook(db, payload)
    return DeployWindowRead.model_validate(window)
