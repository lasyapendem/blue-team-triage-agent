"""Pydantic schemas for Alerting, Break-Glass SSM Automation, and Simulator endpoints."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class AlertDeliveryRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    finding_id: int | None = None
    channel: str
    severity_score: str
    recipient: str
    status: str
    dedup_key: str | None = None
    message_preview: str
    provider_response: str | None = None
    created_at: datetime


class BreakGlassPlaybookRead(BaseModel):
    playbook_id: str
    title: str
    ssm_document: str
    description: str
    rollback: str


class BreakGlassExecuteRequest(BaseModel):
    finding_uid: str
    playbook_id: str
    approved_by: str | None = None
    approval_reason: str
    target_override: str | None = None


class BreakGlassActionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    action_uid: str
    finding_id: int
    playbook_id: str
    target_resource: str
    approved_by: str
    approval_reason: str
    execution_mode: str
    status: str
    ssm_command_payload: dict[str, Any]
    outcome_detail: str
    created_at: datetime


class SimulatorScenarioRead(BaseModel):
    key: str
    title: str
    detector: str
    description: str
    expected_severity: str


class SimulateScenarioRequest(BaseModel):
    scenario_key: str
