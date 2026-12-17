"""Security finding and triage result ORM models."""

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base
from app.models.base import TimestampMixin, utc_now

if TYPE_CHECKING:
    from app.models.actions import AlertDelivery, BreakGlassAction, IncidentRegisterEntry


class SecurityFinding(TimestampMixin, Base):
    """Normalized finding ingested from ASFF (Security Hub/GuardDuty/Inspector) or EventBridge."""

    __tablename__ = "security_findings"
    __table_args__ = (
        Index("ix_findings_detector_status", "source_detector", "triage_status"),
        Index("ix_findings_observed_at", "observed_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    finding_uid: Mapped[str] = mapped_column(String(160), unique=True, index=True, nullable=False)
    external_finding_id: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    # guardduty | inspector | eventbridge | security_hub
    source_detector: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    # asff | eventbridge | simulator
    ingest_channel: Mapped[str] = mapped_column(String(40), default="asff", nullable=False)
    rule_or_type: Mapped[str] = mapped_column(String(200), index=True, nullable=False)
    raw_severity_label: Mapped[str] = mapped_column(String(30), default="MEDIUM", nullable=False)
    raw_severity_score: Mapped[int | None] = mapped_column(Integer, nullable=True)

    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)

    account_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    region: Mapped[str | None] = mapped_column(String(40), nullable=True)
    resource_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    resource_id: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    service_name: Mapped[str | None] = mapped_column(String(160), nullable=True)

    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    actor: Mapped[str | None] = mapped_column(String(160), nullable=True)
    access_key_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # pending | triaged
    triage_status: Mapped[str] = mapped_column(String(30), default="pending", index=True, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    raw_payload_json: Mapped[str] = mapped_column(Text, nullable=False)

    triage_result: Mapped["TriageResult | None"] = relationship(
        back_populates="finding", uselist=False, cascade="all, delete-orphan"
    )
    alert_deliveries: Mapped[list["AlertDelivery"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )
    break_glass_actions: Mapped[list["BreakGlassAction"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )
    register_entries: Mapped[list["IncidentRegisterEntry"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )


class TriageResult(Base):
    """Deterministic enrichment, P1/P2/P3 score, and LLM plain-English summary."""

    __tablename__ = "triage_results"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("security_findings.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    # P1 | P2 | P3
    severity_score: Mapped[str] = mapped_column(String(10), index=True, nullable=False)
    matched_rule: Mapped[str] = mapped_column(String(120), nullable=False)
    scoring_reason: Mapped[str] = mapped_column(Text, nullable=False)

    ip_status: Mapped[str] = mapped_column(String(40), nullable=False)
    deploy_status: Mapped[str] = mapped_column(String(40), nullable=False)
    is_pci_scope: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    enrichment_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)

    recommended_channel: Mapped[str] = mapped_column(String(40), nullable=False)  # phone_page | slack_digest
    recommended_break_glass: Mapped[str | None] = mapped_column(String(64), nullable=True)

    plain_english_summary: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_next_steps_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    model_name: Mapped[str] = mapped_column(String(120), nullable=False)
    generation_mode: Mapped[str] = mapped_column(String(40), nullable=False)  # ollama | deterministic_fallback
    digested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    finding: Mapped["SecurityFinding"] = relationship(back_populates="triage_result")
