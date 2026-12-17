"""Alerting (Twilio/PagerDuty/Slack Digest) and Break-Glass SSM Automation API routes."""

import json

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_incident_manager
from app.database.session import get_db
from app.models.actions import BreakGlassAction
from app.models.auth import UserAccount
from app.schemas.actions import (
    AlertDeliveryRead,
    BreakGlassActionRead,
    BreakGlassExecuteRequest,
    BreakGlassPlaybookRead,
)
from app.services.alerting import list_alert_deliveries, send_p3_slack_digest
from app.services.break_glass import (
    PLAYBOOK_SPECS,
    execute_break_glass,
    list_break_glass_actions,
)

router = APIRouter(prefix="/actions", tags=["Actions & Break-Glass"])


def _to_break_glass_read(action: BreakGlassAction) -> BreakGlassActionRead:
    return BreakGlassActionRead(
        id=action.id,
        action_uid=action.action_uid,
        finding_id=action.finding_id,
        playbook_id=action.playbook_id,
        target_resource=action.target_resource,
        approved_by=action.approved_by,
        approval_reason=action.approval_reason,
        execution_mode=action.execution_mode,
        status=action.status,
        ssm_command_payload=json.loads(action.ssm_command_payload_json),
        outcome_detail=action.outcome_detail,
        created_at=action.created_at,
    )


@router.get("/alerts", response_model=list[AlertDeliveryRead])
def get_alert_deliveries(
    limit: int = Query(default=100, ge=1, le=500),
    _user: UserAccount = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[AlertDeliveryRead]:
    """List recent P1/P2 phone pages and P3 Slack daily digests."""
    return [AlertDeliveryRead.model_validate(item) for item in list_alert_deliveries(db, limit=limit)]


@router.post("/slack-digest", response_model=AlertDeliveryRead, status_code=201)
def trigger_p3_slack_digest(
    _manager: UserAccount = Depends(require_incident_manager),
    db: Session = Depends(get_db),
) -> AlertDeliveryRead:
    """Batch recent P3 findings into a single Slack daily digest."""
    row = send_p3_slack_digest(db)
    return AlertDeliveryRead.model_validate(row)


@router.get("/break-glass/playbooks", response_model=list[BreakGlassPlaybookRead])
def get_break_glass_playbooks(
    _user: UserAccount = Depends(get_current_user),
) -> list[BreakGlassPlaybookRead]:
    """List the four pre-defined SSM Break-Glass containment playbooks."""
    return [
        BreakGlassPlaybookRead(
            playbook_id=playbook_id,
            title=spec["title"],
            ssm_document=spec["ssm_document"],
            description=spec["description"],
            rollback=spec["rollback"],
        )
        for playbook_id, spec in PLAYBOOK_SPECS.items()
    ]


@router.post("/break-glass/execute", response_model=BreakGlassActionRead, status_code=201)
def run_break_glass_playbook(
    payload: BreakGlassExecuteRequest,
    current_user: UserAccount = Depends(require_incident_manager),
    db: Session = Depends(get_db),
) -> BreakGlassActionRead:
    """Execute a guarded Break-Glass SSM playbook after mandatory human approval from verified operator."""
    verified_approver = f"{current_user.full_name} ({current_user.email})"
    try:
        action = execute_break_glass(
            db,
            finding_uid=payload.finding_uid,
            playbook_id=payload.playbook_id,
            approved_by=verified_approver,
            approval_reason=payload.approval_reason,
            target_override=payload.target_override,
        )
        return _to_break_glass_read(action)
    except ValueError as exc:
        msg = str(exc)
        status_code = 404 if "not found" in msg.lower() else 400
        raise HTTPException(status_code=status_code, detail=msg) from exc


@router.get("/break-glass/history", response_model=list[BreakGlassActionRead])
def get_break_glass_history(
    limit: int = Query(default=100, ge=1, le=500),
    _user: UserAccount = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[BreakGlassActionRead]:
    """List audited Break-Glass SSM containment executions."""
    return [_to_break_glass_read(a) for a in list_break_glass_actions(db, limit=limit)]
