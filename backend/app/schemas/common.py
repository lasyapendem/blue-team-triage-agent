"""Shared health and status response schemas."""

from pydantic import BaseModel


class HealthResponse(BaseModel):
    status: str
    app_name: str
    database_connected: bool
    ollama_base_url: str
    ollama_configured_model: str
    ollama_available: bool
    alert_dry_run: bool
    alert_cooldown_minutes: int = 15
    rbac_enforced: bool = True
    break_glass_live_enabled: bool
    aws_live_configured: bool
