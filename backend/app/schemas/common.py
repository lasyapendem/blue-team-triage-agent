"""Shared health and status response schemas."""

from pydantic import BaseModel


class HealthResponse(BaseModel):
    status: str
    app_name: str
    database_connected: bool
    database_backend: str = "sqlite"
    ollama_base_url: str
    ollama_configured_model: str
    ollama_available: bool
    alert_dry_run: bool
    alert_cooldown_minutes: int = 15
    p3_digest_schedule_enabled: bool = True
    p3_digest_interval_minutes: int = 1440
    sse_clients_connected: int = 0
    rag_enabled: bool = True
    rag_indexed_count: int = 0
    embedding_model_name: str = "sentence-transformers/all-MiniLM-L6-v2"
    rbac_enforced: bool = True
    break_glass_live_enabled: bool
    aws_live_configured: bool
