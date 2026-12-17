"""Authenticated RAG past-incident memory routes."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import get_current_user, require_incident_manager
from app.database.session import get_db
from app.models.auth import UserAccount
from app.models.finding import SecurityFinding
from app.schemas.rag import RagMatchRead, RagMemoryItemCreate, RagStatusResponse
from app.services.rag import (
    create_custom_memory_entry,
    get_rag_status,
    query_similar_incidents_for_finding,
    search_memory,
    seed_historical_playbooks,
)

router = APIRouter(prefix="/rag", tags=["RAG Incident Memory"])


@router.get("/status", response_model=RagStatusResponse)
def read_rag_status(_user: UserAccount = Depends(get_current_user)) -> RagStatusResponse:
    return RagStatusResponse(**get_rag_status())


@router.get("/search", response_model=list[RagMatchRead])
def search_incident_memory(
    q: str = Query(..., min_length=2),
    top_k: int = Query(default=3, ge=1, le=10),
    _user: UserAccount = Depends(get_current_user),
) -> list[RagMatchRead]:
    return search_memory(q, top_k=top_k)


@router.get("/similar/{finding_uid}", response_model=list[RagMatchRead])
def read_similar_incidents(
    finding_uid: str,
    top_k: int = Query(default=3, ge=1, le=8),
    _user: UserAccount = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[RagMatchRead]:
    finding = db.scalar(
        select(SecurityFinding)
        .options(selectinload(SecurityFinding.triage_result))
        .where(SecurityFinding.finding_uid == finding_uid)
    )
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_uid}' not found.")
    return query_similar_incidents_for_finding(finding, top_k=top_k)


@router.post("/incidents", response_model=RagMatchRead, status_code=201)
def add_memory_incident(
    payload: RagMemoryItemCreate,
    _manager: UserAccount = Depends(require_incident_manager),
) -> RagMatchRead:
    return create_custom_memory_entry(payload)


@router.post("/seed-defaults", response_model=RagStatusResponse, status_code=201)
def seed_rag_memory(_manager: UserAccount = Depends(require_incident_manager)) -> RagStatusResponse:
    seed_historical_playbooks(only_if_empty=False)
    return RagStatusResponse(**get_rag_status())
