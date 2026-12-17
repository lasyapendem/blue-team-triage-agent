"""Pydantic schemas for Triage results and immutable Incident Register."""

from datetime import datetime
from typing import Any
from pydantic import BaseModel, ConfigDict

from app.schemas.ingestion import SecurityFindingRead


class TriageRequest(BaseModel):
    finding_uid: str
    model_name: str | None = None


class TriageResultRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    finding_id: int
    severity_score: str
    matched_rule: str
    scoring_reason: str
    ip_status: str
    deploy_status: str
    is_pci_scope: bool
    enrichment: dict[str, Any]
    recommended_channel: str
    recommended_break_glass: str | None = None
    plain_english_summary: str
    recommended_next_steps: list[str]
    model_name: str
    generation_mode: str
    digested_at: datetime | None = None
    created_at: datetime


class FindingWithTriageRead(SecurityFindingRead):
    triage_result: TriageResultRead | None = None


class IncidentRegisterEntryRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_uid: str
    finding_id: int
    event_kind: str
    severity_score: str
    source_detector: str
    summary: str
    prev_hash: str
    record_hash: str
    worm_exported: bool
    worm_uri: str | None = None
    created_at: datetime


class RegisterVerifyResponse(BaseModel):
    valid: bool
    total_entries: int
    broken_incident_uid: str | None = None
