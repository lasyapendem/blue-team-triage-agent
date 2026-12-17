"""Guarded Break-Glass SSM Automation runner (dry-run by default; boto3 SSM when armed)."""

from datetime import datetime, timezone
import json
import logging
from typing import Any
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.config import get_settings
from app.models.actions import BreakGlassAction
from app.models.finding import SecurityFinding
from app.services.events import event_bus
from app.services.incident_register import append_register_entry
from app.services.rag import index_break_glass_resolution

logger = logging.getLogger(__name__)

PLAYBOOK_SPECS: dict[str, dict[str, str]] = {
    "waf_block_all": {
        "title": "WAF Emergency Block-All",
        "ssm_document": "BlueTeam-WafBlockAllAutomation",
        "description": "Attach emergency block rule to target AWS WAF WebACL.",
        "rollback": "Remove emergency priority rule from WebACL.",
    },
    "pause_payouts": {
        "title": "Pause Business Payouts",
        "ssm_document": "BlueTeam-PausePayoutsAutomation",
        "description": "Set /prod/payouts/enabled SSM parameter to 'false' to halt outbound funds.",
        "rollback": "Restore /prod/payouts/enabled to 'true' after Incident Manager approval.",
    },
    "disable_key": {
        "title": "Disable Compromised IAM Key",
        "ssm_document": "BlueTeam-DisableIamAccessKey",
        "description": "Call iam:UpdateAccessKey(Status='Inactive') on compromised AccessKeyId.",
        "rollback": "Issue new key via Secrets Manager and delete compromised key.",
    },
    "scale_to_0": {
        "title": "Scale Compromised ECS Service to 0",
        "ssm_document": "BlueTeam-ScaleEcsServiceZero",
        "description": "Call ecs:UpdateService(desiredCount=0) on compromised Fargate workload.",
        "rollback": "Deploy patched ECR image and restore previous desiredCount.",
    },
}


def execute_break_glass(
    db: Session,
    *,
    finding_uid: str,
    playbook_id: str,
    approved_by: str,
    approval_reason: str,
    target_override: str | None = None,
) -> BreakGlassAction:
    """Validate approval & execute Break-glass SSM playbook safely (dry-run unless armed)."""
    if playbook_id not in PLAYBOOK_SPECS:
        raise ValueError(f"Unsupported Break-glass playbook '{playbook_id}'. Allowed: {sorted(PLAYBOOK_SPECS)}")
    if not approved_by.strip() or not approval_reason.strip():
        raise ValueError("Explicit human approval ('approved_by' and 'approval_reason') is mandatory.")

    finding = db.scalar(
        select(SecurityFinding)
        .options(selectinload(SecurityFinding.triage_result))
        .where(SecurityFinding.finding_uid == finding_uid)
    )
    if not finding:
        raise ValueError(f"Finding '{finding_uid}' not found.")

    settings = get_settings()
    spec = PLAYBOOK_SPECS[playbook_id]
    target = (
        (target_override or "").strip()
        or finding.access_key_id
        or finding.resource_id
        or finding.service_name
        or finding.finding_uid
    )

    ssm_payload: dict[str, Any] = {
        "DocumentName": spec["ssm_document"],
        "Parameters": {
            "FindingUid": [finding.finding_uid],
            "TargetResource": [target],
            "ApprovedBy": [approved_by.strip()],
        },
    }

    if settings.break_glass_live_enabled:
        try:
            import boto3

            ssm = boto3.client("ssm", region_name=settings.aws_region)
            res = ssm.start_automation_execution(**ssm_payload)
            exec_mode = "executed_live"
            status = "succeeded"
            outcome = f"Live SSM Automation started: {res.get('AutomationExecutionId', 'ok')}"
        except Exception as exc:
            exec_mode = "executed_live"
            status = "failed"
            outcome = f"Live SSM execution failed: {exc}"
    else:
        exec_mode = "dry_run"
        status = "simulated_ok"
        outcome = (
            f"Dry-run simulated '{playbook_id}' ({spec['description']}) on target '{target}'. "
            f"Rollback note: {spec['rollback']}"
        )

    action = BreakGlassAction(
        action_uid=f"bg-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}",
        finding_id=finding.id,
        playbook_id=playbook_id,
        target_resource=target,
        approved_by=approved_by.strip(),
        approval_reason=approval_reason.strip(),
        execution_mode=exec_mode,
        status=status,
        ssm_command_payload_json=json.dumps(ssm_payload, ensure_ascii=False),
        outcome_detail=outcome,
    )
    db.add(action)
    db.commit()
    db.refresh(action)

    sev = finding.triage_result.severity_score if finding.triage_result else "P1"
    append_register_entry(
        db,
        finding=finding,
        event_kind="break_glass_executed",
        severity_score=sev,
        summary=f"Break-glass '{playbook_id}' ({exec_mode}/{status}) approved by {approved_by.strip()}: {outcome}",
        evidence_payload={
            "action_uid": action.action_uid,
            "playbook_id": playbook_id,
            "target_resource": target,
            "approved_by": approved_by.strip(),
            "approval_reason": approval_reason.strip(),
            "execution_mode": exec_mode,
            "status": status,
        },
    )
    try:
        index_break_glass_resolution(finding, action)
    except Exception as exc:
        logger.warning("RAG Break-Glass update skipped for %s: %s", finding.finding_uid, exc)

    event_bus.publish_event(
        "break_glass_executed",
        {
            "action_uid": action.action_uid,
            "playbook_id": playbook_id,
            "target_resource": target,
            "approved_by": approved_by.strip(),
            "execution_mode": exec_mode,
            "status": status,
        },
    )
    return action


def list_break_glass_actions(db: Session, limit: int = 100) -> list[BreakGlassAction]:
    return list(
        db.scalars(select(BreakGlassAction).order_by(BreakGlassAction.id.desc()).limit(limit)).all()
    )
