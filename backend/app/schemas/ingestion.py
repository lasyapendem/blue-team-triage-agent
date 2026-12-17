"""Pydantic schemas for ASFF ingestion, EventBridge events, and stored findings."""

from datetime import datetime
from typing import Any
from pydantic import BaseModel, ConfigDict, Field


class EventBridgeFindingInput(BaseModel):
    rule_name: str = Field(..., min_length=1, max_length=200)
    source: str = "aws.events"
    detail_type: str = "Blue Team Security Rule"
    account_id: str | None = "123456789012"
    region: str | None = "us-east-1"
    timestamp: datetime | None = None
    source_ip: str | None = None
    actor: str | None = None
    access_key_id: str | None = None
    resource_id: str | None = None
    resource_type: str | None = None
    service_name: str | None = None
    severity_label: str = "HIGH"
    title: str | None = None
    summary: str = Field(..., min_length=1)
    is_simulated: bool = False
    raw_event: dict[str, Any] = Field(default_factory=dict)


class SecurityFindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    finding_uid: str
    external_finding_id: str
    source_detector: str
    ingest_channel: str
    rule_or_type: str
    raw_severity_label: str
    raw_severity_score: int | None = None
    title: str
    description: str
    account_id: str | None = None
    region: str | None = None
    resource_type: str | None = None
    resource_id: str | None = None
    service_name: str | None = None
    source_ip: str | None = None
    actor: str | None = None
    access_key_id: str | None = None
    is_simulated: bool
    triage_status: str
    observed_at: datetime
    created_at: datetime


class AsyncIngestAccepted(BaseModel):
    status: str = "accepted"
    queued: int
    finding_uids: list[str]
    message: str
