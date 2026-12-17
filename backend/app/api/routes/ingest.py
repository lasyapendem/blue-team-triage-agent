"""ASFF and EventBridge security signal ingestion routes with sync or async background triage."""

import json
import logging
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Body, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.api.deps import require_ingest_auth
from app.api.routes.findings import _to_finding_with_triage
from app.database.session import get_db
from app.models.finding import SecurityFinding
from app.schemas.ingestion import AsyncIngestAccepted, EventBridgeFindingInput
from app.schemas.triage import FindingWithTriageRead
from app.services.alerting import dispatch_finding_alert
from app.services.events import event_bus
from app.services.ingestion import ingest_asff_payload, ingest_eventbridge_event
from app.services.triage import triage_finding

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/ingest", tags=["Ingestion"])


def _auto_triage_and_alert(db: Session, finding: SecurityFinding) -> None:
    tr = triage_finding(db, finding_uid=finding.finding_uid)
    dispatch_finding_alert(
        db,
        finding=finding,
        triage=tr,
        enrichment_dict=json.loads(tr.enrichment_json),
    )
    db.refresh(finding)


def process_findings_async(finding_uids: list[str], bind_engine: Any) -> None:
    """Background worker processing queued findings asynchronously with an isolated DB session."""
    SessionFactory = sessionmaker(bind=bind_engine, autoflush=False, autocommit=False, expire_on_commit=False)
    worker_db = SessionFactory()
    try:
        for uid in finding_uids:
            try:
                finding = worker_db.scalar(select(SecurityFinding).where(SecurityFinding.finding_uid == uid))
                if finding:
                    _auto_triage_and_alert(worker_db, finding)
            except Exception as exc:
                logger.exception("Async background triage failed for %s: %s", uid, exc)
                worker_db.rollback()
    finally:
        worker_db.close()


def _queue_async_findings(
    background_tasks: BackgroundTasks,
    db: Session,
    findings: list[SecurityFinding],
) -> JSONResponse:
    uids = [f.finding_uid for f in findings]
    for f in findings:
        event_bus.publish_event(
            "finding_created",
            {
                "finding_uid": f.finding_uid,
                "title": f.title,
                "service_name": f.service_name,
                "source_detector": f.source_detector,
                "triage_status": f.triage_status,
            },
        )
    background_tasks.add_task(process_findings_async, uids, db.get_bind())
    accepted = AsyncIngestAccepted(
        queued=len(uids),
        finding_uids=uids,
        message="Accepted into background triage queue (202). Live UI updates will stream automatically.",
    )
    return JSONResponse(status_code=202, content=accepted.model_dump())


@router.post("/asff", response_model=list[FindingWithTriageRead] | AsyncIngestAccepted, status_code=201)
def ingest_asff(
    background_tasks: BackgroundTasks,
    payload: dict[str, Any] = Body(...),
    auto_triage: bool = Query(default=True),
    async_mode: bool = Query(default=False),
    _caller: str = Depends(require_ingest_auth),
    db: Session = Depends(get_db),
) -> list[FindingWithTriageRead] | JSONResponse:
    """Ingest AWS Security Hub ASFF findings; supports sync (201) or non-blocking async queue (202)."""
    try:
        findings = ingest_asff_payload(db, payload=payload, is_simulated=bool(payload.get("is_simulated", False)))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if auto_triage and async_mode:
        return _queue_async_findings(background_tasks, db, findings)

    if auto_triage:
        for f in findings:
            _auto_triage_and_alert(db, f)
    return [_to_finding_with_triage(f) for f in findings]


@router.post("/eventbridge", response_model=FindingWithTriageRead | AsyncIngestAccepted, status_code=201)
def ingest_eventbridge(
    background_tasks: BackgroundTasks,
    payload: EventBridgeFindingInput,
    auto_triage: bool = Query(default=True),
    async_mode: bool = Query(default=False),
    _caller: str = Depends(require_ingest_auth),
    db: Session = Depends(get_db),
) -> FindingWithTriageRead | JSONResponse:
    """Ingest a custom EventBridge security signal; supports sync (201) or async queue (202)."""
    finding = ingest_eventbridge_event(db, payload)
    if auto_triage and async_mode:
        return _queue_async_findings(background_tasks, db, [finding])

    if auto_triage:
        _auto_triage_and_alert(db, finding)
    return _to_finding_with_triage(finding)
