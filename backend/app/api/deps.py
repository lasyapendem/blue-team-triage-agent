"""Shared FastAPI authentication, RBAC, and webhook/ingestion security dependencies."""

import hmac

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db
from app.models.auth import UserAccount
from app.services.auth import (
    ROLE_INCIDENT_MANAGER,
    decode_access_token,
    get_user_by_email,
    get_user_by_id,
    verify_hmac_sha256_signature,
)


def _extract_bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1].strip() or None


def _resolve_user_from_header(authorization: str | None, db: Session) -> UserAccount:
    token = _extract_bearer_token(authorization)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Sign in to obtain a session token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    settings = get_settings()
    try:
        claims = decode_access_token(token, secret_key=settings.auth_secret_key)
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user: UserAccount | None = None
    uid = claims.get("uid")
    if isinstance(uid, int):
        user = get_user_by_id(db, uid)
    if not user and isinstance(claims.get("sub"), str):
        user = get_user_by_email(db, claims["sub"])

    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Operator account is inactive or no longer exists.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def get_current_user(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> UserAccount:
    """Require a valid signed Bearer JWT belonging to an active console user."""
    return _resolve_user_from_header(authorization, db)


def require_incident_manager(
    current_user: UserAccount = Depends(get_current_user),
) -> UserAccount:
    """Restrict write, simulation, and Break-Glass containment routes to Incident Managers."""
    if current_user.role != ROLE_INCIDENT_MANAGER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Incident Manager role required for this operation.",
        )
    return current_user


async def require_ingest_auth(
    request: Request,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
    x_hub_signature_256: str | None = Header(default=None),
    x_ingest_signature: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> str:
    """Authenticate signal ingestion via HMAC-SHA256, API key, or Incident Manager JWT."""
    settings = get_settings()
    sig_header = x_hub_signature_256 or x_ingest_signature
    if sig_header is not None:
        body = await request.body()
        if not settings.ingest_hmac_secret or not verify_hmac_sha256_signature(
            body=body, signature_header=sig_header, secret=settings.ingest_hmac_secret
        ):
            raise HTTPException(status_code=401, detail="Invalid ingestion HMAC signature.")
        return "hmac_webhook"

    if x_api_key is not None:
        if not settings.ingest_api_key or not hmac.compare_digest(x_api_key.strip(), settings.ingest_api_key):
            raise HTTPException(status_code=401, detail="Invalid ingestion API key.")
        return "api_key"

    if authorization is not None:
        user = _resolve_user_from_header(authorization, db)
        if user.role != ROLE_INCIDENT_MANAGER:
            raise HTTPException(status_code=403, detail="Incident Manager role required to ingest signals.")
        return f"operator:{user.email}"

    raise HTTPException(
        status_code=401,
        detail="Signal ingestion requires X-API-Key, HMAC-SHA256 signature, or Incident Manager Bearer token.",
    )


async def require_bitbucket_webhook_auth(
    request: Request,
    authorization: str | None = Header(default=None),
    x_hub_signature: str | None = Header(default=None),
    x_hub_signature_256: str | None = Header(default=None),
    x_webhook_secret: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> str:
    """Authenticate Bitbucket deploy webhooks via HMAC-SHA256, shared secret, or Incident Manager JWT."""
    settings = get_settings()
    sig_header = x_hub_signature_256 or x_hub_signature
    if sig_header is not None:
        body = await request.body()
        if not settings.bitbucket_webhook_secret or not verify_hmac_sha256_signature(
            body=body, signature_header=sig_header, secret=settings.bitbucket_webhook_secret
        ):
            raise HTTPException(status_code=401, detail="Invalid Bitbucket HMAC signature.")
        return "bitbucket_hmac"

    if x_webhook_secret is not None:
        if not settings.bitbucket_webhook_secret or not hmac.compare_digest(
            x_webhook_secret, settings.bitbucket_webhook_secret
        ):
            raise HTTPException(status_code=401, detail="Invalid Bitbucket webhook secret.")
        return "bitbucket_secret"

    if authorization is not None:
        user = _resolve_user_from_header(authorization, db)
        if user.role != ROLE_INCIDENT_MANAGER:
            raise HTTPException(status_code=403, detail="Incident Manager role required to simulate deploy webhooks.")
        return f"operator:{user.email}"

    raise HTTPException(
        status_code=401,
        detail="Bitbucket webhook requires HMAC signature, webhook secret, or Incident Manager Bearer token.",
    )
