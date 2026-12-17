"""Pydantic schemas for RAG historical incident memory and semantic similarity results."""

from pydantic import BaseModel, Field


class RagMemoryItemCreate(BaseModel):
    doc_id: str | None = Field(default=None, max_length=120)
    title: str = Field(..., min_length=3, max_length=200)
    severity_score: str = Field(default="P1", pattern="^P[123]$")
    matched_rule: str = Field(default="custom_runbook", max_length=120)
    service_name: str | None = Field(default=None, max_length=120)
    root_cause: str = Field(..., min_length=5)
    verified_fix: str = Field(..., min_length=5)
    source_kind: str = Field(default="historical_runbook", max_length=40)


class RagMatchRead(BaseModel):
    doc_id: str
    title: str
    severity_score: str
    matched_rule: str
    service_name: str
    root_cause: str
    verified_fix: str
    source_kind: str
    similarity_score: float
    finding_uid: str | None = None
    verified: bool = True


class RagStatusResponse(BaseModel):
    enabled: bool
    backend: str
    embedding_model: str
    indexed_documents: int
