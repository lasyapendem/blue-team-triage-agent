"""ASFF and EventBridge security signal ingestion routes with automatic triage."""

import json
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import require_ingest_auth
from app.api.routes.findings import _to_finding_with_triage
from app.database.session import get_db
from app.schemas.ingestion import EventBridgeFindingInput
from app.schemas.triage import FindingWithTriageRead
from app.services.alerting import dispatch_finding_alert
from app.services.ingestion import ingest_asff_payload, ingest_eventbridge_event
from app.services.triage import triage_finding

router = APIRouter(prefix="/ingest", tags=["Ingestion"])


def _auto_triage_and_alert(db: Session, finding) -> None:
    tr = triage_finding(db, finding_uid=finding.finding_uid)
    dispatch_finding_alert(
        db,
        finding=finding,
        triage=tr,
        enrichment_dict=json.loads(tr.enrichment_json),
    )
    db.refresh(finding)


@router.post("/asff", response_model=list[FindingWithTriageRead], status_code=201)
def ingest_asff(
    payload: dict[str, Any] = Body(...),
    auto_triage: bool = Query(default=True),
    _caller: str = Depends(require_ingest_auth),
    db: Session = Depends(get_db),
) -> list[FindingWithTriageRead]:
    """Ingest one or more AWS Security Hub ASFF findings and run deterministic triage."""
    try:
        findings = ingest_asff_payload(db, payload=payload, is_simulated=bool(payload.get("is_simulated", False)))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if auto_triage:
        for f in findings:
            _auto_triage_and_alert(db, f)
    return [_to_finding_with_triage(f) for f in findings]


@router.post("/eventbridge", response_model=FindingWithTriageRead, status_code=201)
def ingest_eventbridge(
    payload: EventBridgeFindingInput,
    auto_triage: bool = Query(default=True),
    _caller: str = Depends(require_ingest_auth),
    db: Session = Depends(get_db),
) -> FindingWithTriageRead:
    """Ingest a custom EventBridge security rule trigger and run deterministic triage."""
    finding = ingest_eventbridge_event(db, payload)
    if auto_triage:
        _auto_triage_and_alert(db, finding)
    return _to_finding_with_triage(finding)
