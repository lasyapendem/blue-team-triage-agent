"""Alerting, Break-Glass SSM Automation, and Immutable Incident Register ORM models."""

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base
from app.models.base import utc_now

if TYPE_CHECKING:
    from app.models.finding import SecurityFinding


class AlertDelivery(Base):
    """Audit row for P1/P2 Twilio/PagerDuty pages and P3 Slack daily digests."""

    __tablename__ = "alert_deliveries"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    finding_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_findings.id", ondelete="CASCADE"), index=True, nullable=True
    )
    # twilio_sms | twilio_voice | twilio_whatsapp | pagerduty | slack_digest
    channel: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
    severity_score: Mapped[str] = mapped_column(String(10), nullable=False)
    recipient: Mapped[str] = mapped_column(String(160), nullable=False)
    # dry_run | sent | failed | suppressed_cooldown
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    dedup_key: Mapped[str | None] = mapped_column(String(200), index=True, nullable=True)
    message_preview: Mapped[str] = mapped_column(Text, nullable=False)
    provider_response: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    finding: Mapped["SecurityFinding | None"] = relationship(back_populates="alert_deliveries")


class BreakGlassAction(Base):
    """Audited Break-Glass SSM Automation playbook execution (dry-run or live)."""

    __tablename__ = "break_glass_actions"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    action_uid: Mapped[str] = mapped_column(String(100), unique=True, index=True, nullable=False)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("security_findings.id", ondelete="CASCADE"), index=True, nullable=False
    )
    # waf_block_all | pause_payouts | disable_key | scale_to_0
    playbook_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    target_resource: Mapped[str] = mapped_column(String(255), nullable=False)
    approved_by: Mapped[str] = mapped_column(String(120), nullable=False)
    approval_reason: Mapped[str] = mapped_column(Text, nullable=False)
    # dry_run | executed_live | failed
    execution_mode: Mapped[str] = mapped_column(String(30), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    ssm_command_payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    outcome_detail: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    finding: Mapped["SecurityFinding"] = relationship(back_populates="break_glass_actions")


class IncidentRegisterEntry(Base):
    """Append-only SHA-256 hash-chained Incident Register (S3 WORM ready)."""

    __tablename__ = "incident_register"
    __table_args__ = (Index("ix_register_severity_created", "severity_score", "created_at"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    incident_uid: Mapped[str] = mapped_column(String(120), unique=True, index=True, nullable=False)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("security_findings.id", ondelete="CASCADE"), index=True, nullable=False
    )
    event_kind: Mapped[str] = mapped_column(String(40), default="triage_recorded", nullable=False)
    severity_score: Mapped[str] = mapped_column(String(10), nullable=False)
    source_detector: Mapped[str] = mapped_column(String(64), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    canonical_payload_json: Mapped[str] = mapped_column(Text, nullable=False)

    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    worm_exported: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    worm_uri: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    finding: Mapped["SecurityFinding"] = relationship(back_populates="register_entries")
