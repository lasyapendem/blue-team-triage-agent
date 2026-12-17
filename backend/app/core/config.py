"""Application settings loaded from .env with safe $0 local defaults."""

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]
PROJECT_ROOT = BACKEND_DIR.parent


class Settings(BaseSettings):
    """Typed environment settings for Blue Team Security Triage Agent."""

    model_config = SettingsConfigDict(
        env_file=(str(PROJECT_ROOT / ".env"), str(BACKEND_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Blue Team Security Triage Agent"
    app_env: str = "development"
    log_level: str = "INFO"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Authentication & RBAC (JWT HS256 signed session tokens)
    auth_secret_key: str = "dev-only-blue-team-local-jwt-secret-change-in-prod"
    auth_token_expire_minutes: int = 480

    # Database & Local Incident Register Storage
    database_url: str = Field(
        default=f"sqlite:///{(BACKEND_DIR / 'data' / 'blue_team_triage.db').as_posix()}"
    )
    incident_register_export_dir: Path = Field(default=BACKEND_DIR / "data" / "incident_register")
    chroma_persist_dir: Path = Field(default=BACKEND_DIR / "data" / "chroma_rag")
    embedding_model_name: str = "sentence-transformers/all-MiniLM-L6-v2"

    # Local Ollama Inference
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5:7b"
    ollama_timeout_seconds: int = 90

    # Alerting & Notifications (Dry-run safe default)
    alert_dry_run: bool = True
    alert_cooldown_minutes: int = 15
    p3_digest_schedule_enabled: bool = True
    p3_digest_interval_minutes: int = 1440
    # auto | sms | voice | whatsapp | pagerduty
    twilio_alert_channel: str = "auto"
    twilio_account_sid: str = ""
    twilio_auth_token: str = ""
    twilio_from_number: str = ""
    twilio_voice_url: str = "https://demo.twilio.com/docs/voice.xml"
    twilio_whatsapp_from: str = "whatsapp:+14155238886"
    default_incident_manager_phone: str = ""
    pagerduty_routing_key: str = ""
    slack_webhook_url: str = ""

    # Ingestion & Webhook Security Validation
    bitbucket_webhook_secret: str = ""
    ingest_api_key: str = ""
    ingest_hmac_secret: str = ""

    # Break-Glass SSM Safety Gate (MUST stay false unless intentionally armed)
    break_glass_live_enabled: bool = False

    # Optional AWS Connector Configuration
    aws_region: str = "us-east-1"
    s3_worm_bucket_name: str = ""
    s3_worm_retention_days: int = 365

    @property
    def cors_origin_list(self) -> List[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    def resolve_path(self, path_value: Path) -> Path:
        if path_value.is_absolute():
            return path_value
        return (BACKEND_DIR / path_value).resolve()

    def ensure_directories(self) -> None:
        self.resolve_path(BACKEND_DIR / "data").mkdir(parents=True, exist_ok=True)
        self.resolve_path(self.incident_register_export_dir).mkdir(parents=True, exist_ok=True)
        self.resolve_path(self.chroma_persist_dir).mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_directories()
    return settings
