"""Context Store CRUD and Bitbucket pipeline deploy window management."""

from datetime import datetime, timezone
import ipaddress

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.context import AssetOwner, DeployWindow, KnownIp
from app.schemas.context import (
    AssetOwnerCreate,
    BitbucketWebhookPayload,
    KnownIpCreate,
    SeedDefaultsResponse,
)


def list_known_ips(db: Session) -> list[KnownIp]:
    return list(db.scalars(select(KnownIp).order_by(KnownIp.id.asc())).all())


def create_known_ip(db: Session, payload: KnownIpCreate) -> KnownIp:
    try:
        normalized_cidr = str(ipaddress.ip_network(payload.cidr_or_ip.strip(), strict=False))
    except ValueError as exc:
        raise ValueError(f"Invalid IP or CIDR '{payload.cidr_or_ip}': {exc}") from exc

    existing = db.scalar(select(KnownIp).where(KnownIp.cidr_or_ip == normalized_cidr))
    if existing:
        raise ValueError(f"Known IP/CIDR '{normalized_cidr}' already exists.")

    row = KnownIp(
        cidr_or_ip=normalized_cidr,
        label=payload.label.strip(),
        category=payload.category.strip(),
        trusted=payload.trusted,
        notes=payload.notes,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def delete_known_ip(db: Session, ip_id: int) -> bool:
    row = db.scalar(select(KnownIp).where(KnownIp.id == ip_id))
    if not row:
        return False
    db.delete(row)
    db.commit()
    return True


def list_asset_owners(db: Session) -> list[AssetOwner]:
    return list(db.scalars(select(AssetOwner).order_by(AssetOwner.service_name.asc())).all())


def create_asset_owner(db: Session, payload: AssetOwnerCreate) -> AssetOwner:
    existing = db.scalar(select(AssetOwner).where(AssetOwner.resource_pattern == payload.resource_pattern))
    if existing:
        raise ValueError(f"Asset owner mapping for '{payload.resource_pattern}' already exists.")
    row = AssetOwner(
        resource_pattern=payload.resource_pattern.strip(),
        service_name=payload.service_name.strip(),
        owner_team=payload.owner_team.strip(),
        owner_name=payload.owner_name.strip(),
        oncall_phone=payload.oncall_phone,
        slack_channel=payload.slack_channel,
        is_pci_scope=payload.is_pci_scope,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def delete_asset_owner(db: Session, owner_id: int) -> bool:
    row = db.scalar(select(AssetOwner).where(AssetOwner.id == owner_id))
    if not row:
        return False
    db.delete(row)
    db.commit()
    return True


def list_deploy_windows(db: Session, limit: int = 50) -> list[DeployWindow]:
    return list(
        db.scalars(select(DeployWindow).order_by(DeployWindow.started_at.desc(), DeployWindow.id.desc()).limit(limit)).all()
    )


def record_bitbucket_webhook(db: Session, payload: BitbucketWebhookPayload) -> DeployWindow:
    """Create or update a Bitbucket CI/CD deploy window in the Context Store."""
    normalized_state = payload.state.strip().upper()
    now = datetime.now(timezone.utc)
    resolved_service = (payload.service_name or payload.repository_slug).strip()

    existing = db.scalar(select(DeployWindow).where(DeployWindow.pipeline_uuid == payload.pipeline_uuid))
    if existing:
        existing.state = normalized_state
        existing.runner_ip = payload.runner_ip or existing.runner_ip
        existing.actor_name = payload.actor_name or existing.actor_name
        existing.build_number = payload.build_number or existing.build_number
        if normalized_state in {"SUCCESSFUL", "FAILED", "STOPPED"}:
            existing.ended_at = payload.ended_at or now
        db.commit()
        db.refresh(existing)
        return existing

    ended_at = payload.ended_at
    if ended_at is None and normalized_state in {"SUCCESSFUL", "FAILED", "STOPPED"}:
        ended_at = now

    row = DeployWindow(
        repository_slug=payload.repository_slug.strip(),
        service_name=resolved_service,
        pipeline_uuid=payload.pipeline_uuid.strip(),
        build_number=payload.build_number,
        state=normalized_state,
        actor_name=payload.actor_name,
        branch=payload.branch,
        runner_ip=payload.runner_ip,
        started_at=payload.started_at or now,
        ended_at=ended_at,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def seed_default_context(db: Session) -> SeedDefaultsResponse:
    """Seed realistic starter Known IPs and Asset Owners for immediate local evaluation."""
    default_ips = [
        ("10.20.0.0/16", "Corporate Office VPN", "office_vpn", True, "Engineering & SecOps VPN subnet"),
        ("34.199.54.11/32", "Bitbucket Pipelines Runner #1", "bitbucket_runner", True, "Official CI/CD runner IP"),
        ("198.51.100.10/32", "Partner Bank Settlement Gateway", "partner_bank", True, "Allowlisted settlement IP"),
    ]
    ips_added = 0
    for cidr, label, cat, trusted, notes in default_ips:
        if not db.scalar(select(KnownIp).where(KnownIp.cidr_or_ip == cidr)):
            db.add(KnownIp(cidr_or_ip=cidr, label=label, category=cat, trusted=trusted, notes=notes))
            ips_added += 1

    default_owners = [
        (
            "payout-service",
            "payout-service",
            "Core Payments",
            "Alice Chen",
            "+15550101001",
            "#sec-payments",
            True,
        ),
        (
            "checkout-alb",
            "checkout-alb",
            "Edge Platform",
            "Marcus Patel",
            "+15550101002",
            "#sec-edge",
            True,
        ),
        (
            "internal-reports",
            "internal-reports",
            "Analytics Ops",
            "Priya Nair",
            "+15550101003",
            "#sec-internal",
            False,
        ),
    ]
    owners_added = 0
    for pat, svc, team, name, phone, slack, pci in default_owners:
        if not db.scalar(select(AssetOwner).where(AssetOwner.resource_pattern == pat)):
            db.add(
                AssetOwner(
                    resource_pattern=pat,
                    service_name=svc,
                    owner_team=team,
                    owner_name=name,
                    oncall_phone=phone,
                    slack_channel=slack,
                    is_pci_scope=pci,
                )
            )
            owners_added += 1

    db.commit()
    return SeedDefaultsResponse(known_ips_added=ips_added, asset_owners_added=owners_added, deploy_windows_added=0)
