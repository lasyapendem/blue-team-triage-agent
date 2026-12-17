"""Ingested security findings query routes including enrichment & triage output."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import get_current_user
from app.api.routes.triage import to_triage_read
from app.database.session import get_db
from app.models.auth import UserAccount
from app.models.finding import SecurityFinding
from app.schemas.ingestion import SecurityFindingRead
from app.schemas.triage import FindingWithTriageRead
from app.services.triage import list_triaged_findings

router = APIRouter(prefix="/findings", tags=["Findings"])


def _to_finding_with_triage(finding: SecurityFinding) -> FindingWithTriageRead:
    base = SecurityFindingRead.model_validate(finding)
    triage = to_triage_read(finding.triage_result) if finding.triage_result else None
    return FindingWithTriageRead(**base.model_dump(), triage_result=triage)


@router.get("", response_model=list[FindingWithTriageRead])
def read_findings(
    severity: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _user: UserAccount = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[FindingWithTriageRead]:
    items = list_triaged_findings(db, severity=severity or None, limit=limit)
    return [_to_finding_with_triage(item) for item in items]


@router.get("/{finding_uid}", response_model=FindingWithTriageRead)
def read_finding_detail(
    finding_uid: str,
    _user: UserAccount = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingWithTriageRead:
    finding = db.scalar(
        select(SecurityFinding)
        .options(selectinload(SecurityFinding.triage_result))
        .execution_options(populate_existing=True)
        .where(SecurityFinding.finding_uid == finding_uid)
    )
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_uid}' not found.")
    return _to_finding_with_triage(finding)
