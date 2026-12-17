"""Immutable Incident Register API routes (append-only; no update or delete endpoints)."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.session import get_db
from app.models.auth import UserAccount
from app.schemas.triage import IncidentRegisterEntryRead, RegisterVerifyResponse
from app.services.incident_register import list_register_entries, verify_register_chain

router = APIRouter(prefix="/register", tags=["Incident Register (WORM)"])


@router.get("", response_model=list[IncidentRegisterEntryRead])
def read_register(
    limit: int = Query(default=100, ge=1, le=500),
    _user: UserAccount = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[IncidentRegisterEntryRead]:
    return [IncidentRegisterEntryRead.model_validate(item) for item in list_register_entries(db, limit=limit)]


@router.get("/verify", response_model=RegisterVerifyResponse)
def verify_register(
    _user: UserAccount = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RegisterVerifyResponse:
    return RegisterVerifyResponse(**verify_register_chain(db))
