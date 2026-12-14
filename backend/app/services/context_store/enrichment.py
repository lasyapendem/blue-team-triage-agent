"""Context Store enrichment: matches IP CIDRs, active Bitbucket deploys, and asset owners."""

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.context import AssetOwner, DeployWindow, KnownIp
from app.models.finding import SecurityFinding


@dataclass
class EnrichmentContext:
    ip_status: str  # trusted_known_ip | untrusted_ip | no_ip_present
    matched_ip_label: str | None
    matched_ip_category: str | None
    deploy_status: str  # active_deploy | no_active_deploy
    deploy_detail: dict[str, Any] | None
    asset_owner: dict[str, Any] | None
    is_pci_scope: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _ensure_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _match_ip(db: Session, source_ip: str | None) -> tuple[str, str | None, str | None]:
    if not source_ip:
        return "no_ip_present", None, None
    try:
        addr = ipaddress.ip_address(source_ip.strip())
    except ValueError:
        return "untrusted_ip", None, None

    known_rows = db.scalars(select(KnownIp)).all()
    for row in known_rows:
        try:
            net = ipaddress.ip_network(row.cidr_or_ip, strict=False)
            if addr in net:
                if row.trusted:
                    return "trusted_known_ip", row.label, row.category
                return "untrusted_ip", row.label, row.category
        except ValueError:
            continue
    return "untrusted_ip", None, None


def _match_deploy_window(db: Session, finding: SecurityFinding) -> tuple[str, dict[str, Any] | None]:
    observed = _ensure_utc(finding.observed_at)
    windows = db.scalars(
        select(DeployWindow).order_by(DeployWindow.started_at.desc(), DeployWindow.id.desc()).limit(30)
    ).all()

    target_svc = (finding.service_name or "").lower()
    for win in windows:
        win_svc = win.service_name.lower()
        win_repo = win.repository_slug.lower()
        service_matches = (
            not target_svc
            or target_svc in win_svc
            or win_svc in target_svc
            or target_svc in win_repo
        )
        if not service_matches:
            continue

        started = _ensure_utc(win.started_at)
        if win.state == "IN_PROGRESS" and started <= observed + timedelta(minutes=2):
            return "active_deploy", {
                "pipeline_uuid": win.pipeline_uuid,
                "build_number": win.build_number,
                "repository_slug": win.repository_slug,
                "service_name": win.service_name,
                "actor_name": win.actor_name,
                "runner_ip": win.runner_ip,
                "state": win.state,
            }

        if win.state == "SUCCESSFUL" and win.ended_at is not None:
            ended = _ensure_utc(win.ended_at)
            if started <= observed <= ended + timedelta(minutes=5):
                return "active_deploy", {
                    "pipeline_uuid": win.pipeline_uuid,
                    "build_number": win.build_number,
                    "repository_slug": win.repository_slug,
                    "service_name": win.service_name,
                    "actor_name": win.actor_name,
                    "runner_ip": win.runner_ip,
                    "state": "RECENTLY_COMPLETED",
                }
    return "no_active_deploy", None


def _match_asset_owner(db: Session, finding: SecurityFinding) -> tuple[dict[str, Any] | None, bool]:
    owners = db.scalars(select(AssetOwner)).all()
    haystack = " ".join(
        p for p in [finding.service_name, finding.resource_id, finding.title, finding.description] if p
    ).lower()

    for owner in owners:
        pat = owner.resource_pattern.lower()
        svc = owner.service_name.lower()
        if (finding.service_name and finding.service_name.lower() == svc) or pat in haystack or svc in haystack:
            return {
                "service_name": owner.service_name,
                "owner_team": owner.owner_team,
                "owner_name": owner.owner_name,
                "oncall_phone": owner.oncall_phone,
                "slack_channel": owner.slack_channel,
                "is_pci_scope": owner.is_pci_scope,
            }, bool(owner.is_pci_scope)

    inferred_pci = "payout" in haystack or "payment" in haystack or "checkout" in haystack or "pci" in haystack
    return None, inferred_pci


def enrich_finding_context(db: Session, finding: SecurityFinding) -> EnrichmentContext:
    """Enrich a normalized finding against Known IPs, Bitbucket Deploy Windows, and Asset Owners."""
    ip_status, ip_label, ip_cat = _match_ip(db, finding.source_ip)
    deploy_status, deploy_detail = _match_deploy_window(db, finding)
    owner_info, is_pci_scope = _match_asset_owner(db, finding)

    return EnrichmentContext(
        ip_status=ip_status,
        matched_ip_label=ip_label,
        matched_ip_category=ip_cat,
        deploy_status=deploy_status,
        deploy_detail=deploy_detail,
        asset_owner=owner_info,
        is_pci_scope=is_pci_scope,
    )
