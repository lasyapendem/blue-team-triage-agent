"""Triage Agent API routes."""

import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import require_incident_manager
from app.database.session import get_db
from app.models.auth import UserAccount
from app.models.finding import TriageResult
from app.schemas.triage import TriageRequest, TriageResultRead
from app.services.triage import triage_finding

router = APIRouter(prefix="/triage", tags=["Triage Agent"])


def to_triage_read(tr: TriageResult) -> TriageResultRead:
    return TriageResultRead(
        id=tr.id,
        finding_id=tr.finding_id,
        severity_score=tr.severity_score,
        matched_rule=tr.matched_rule,
        scoring_reason=tr.scoring_reason,
        ip_status=tr.ip_status,
        deploy_status=tr.deploy_status,
        is_pci_scope=tr.is_pci_scope,
        enrichment=json.loads(tr.enrichment_json),
        recommended_channel=tr.recommended_channel,
        recommended_break_glass=tr.recommended_break_glass,
        plain_english_summary=tr.plain_english_summary,
        recommended_next_steps=json.loads(tr.recommended_next_steps_json),
        model_name=tr.model_name,
        generation_mode=tr.generation_mode,
        digested_at=tr.digested_at,
        created_at=tr.created_at,
    )


@router.post("/run", response_model=TriageResultRead, status_code=201)
def run_triage(
    payload: TriageRequest,
    _manager: UserAccount = Depends(require_incident_manager),
    db: Session = Depends(get_db),
) -> TriageResultRead:
    try:
        tr = triage_finding(db, finding_uid=payload.finding_uid, model_override=payload.model_name or None)
        return to_triage_read(tr)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
