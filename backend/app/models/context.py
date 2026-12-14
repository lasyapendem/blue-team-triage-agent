"""Context Store ORM models: Known IPs, Bitbucket Deploy Windows, and Asset Owners."""

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.session import Base
from app.models.base import TimestampMixin, utc_now


class KnownIp(TimestampMixin, Base):
    """Trusted IP or CIDR block (office VPN, Bitbucket runner, partner bank)."""

    __tablename__ = "known_ips"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    cidr_or_ip: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    label: Mapped[str] = mapped_column(String(160), nullable=False)
    # office_vpn | bitbucket_runner | partner_bank | waf_allowlist
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    trusted: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)


class DeployWindow(TimestampMixin, Base):
    """CI/CD deployment window populated from Bitbucket Pipeline webhooks."""

    __tablename__ = "deploy_windows"
    __table_args__ = (Index("ix_deploy_windows_service_state", "service_name", "state"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    repository_slug: Mapped[str] = mapped_column(String(160), index=True, nullable=False)
    service_name: Mapped[str] = mapped_column(String(160), index=True, nullable=False)
    pipeline_uuid: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    build_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # IN_PROGRESS | SUCCESSFUL | FAILED | STOPPED
    state: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
    actor_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    branch: Mapped[str | None] = mapped_column(String(120), nullable=True)
    runner_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AssetOwner(TimestampMixin, Base):
    """Maps AWS resources/services to teams, on-call contacts, and PCI DSS scope."""

    __tablename__ = "asset_owners"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    resource_pattern: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    service_name: Mapped[str] = mapped_column(String(160), index=True, nullable=False)
    owner_team: Mapped[str] = mapped_column(String(120), nullable=False)
    owner_name: Mapped[str] = mapped_column(String(120), nullable=False)
    oncall_phone: Mapped[str | None] = mapped_column(String(40), nullable=True)
    slack_channel: Mapped[str | None] = mapped_column(String(120), nullable=True)
    is_pci_scope: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
