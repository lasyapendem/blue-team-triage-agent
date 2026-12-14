"""Pydantic schemas for Context Store (Known IPs, Deploy Windows, Asset Owners) & Bitbucket webhooks."""

from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field


class KnownIpCreate(BaseModel):
    cidr_or_ip: str = Field(..., min_length=3, max_length=64)
    label: str = Field(..., min_length=1, max_length=160)
    category: str = Field(default="office_vpn", max_length=64)
    trusted: bool = True
    notes: str | None = None


class KnownIpRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    cidr_or_ip: str
    label: str
    category: str
    trusted: bool
    notes: str | None = None
    created_at: datetime


class AssetOwnerCreate(BaseModel):
    resource_pattern: str = Field(..., min_length=1, max_length=255)
    service_name: str = Field(..., min_length=1, max_length=160)
    owner_team: str = Field(..., min_length=1, max_length=120)
    owner_name: str = Field(..., min_length=1, max_length=120)
    oncall_phone: str | None = None
    slack_channel: str | None = None
    is_pci_scope: bool = False


class AssetOwnerRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    resource_pattern: str
    service_name: str
    owner_team: str
    owner_name: str
    oncall_phone: str | None = None
    slack_channel: str | None = None
    is_pci_scope: bool
    created_at: datetime


class BitbucketWebhookPayload(BaseModel):
    repository_slug: str = Field(..., min_length=1, max_length=160)
    service_name: str | None = None
    pipeline_uuid: str = Field(..., min_length=1, max_length=128)
    build_number: int | None = None
    state: str = Field(..., min_length=1, max_length=40)
    actor_name: str | None = None
    branch: str | None = "main"
    runner_ip: str | None = None
    started_at: datetime | None = None
    ended_at: datetime | None = None


class DeployWindowRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    repository_slug: str
    service_name: str
    pipeline_uuid: str
    build_number: int | None = None
    state: str
    actor_name: str | None = None
    branch: str | None = None
    runner_ip: str | None = None
    started_at: datetime
    ended_at: datetime | None = None
    created_at: datetime


class SeedDefaultsResponse(BaseModel):
    known_ips_added: int
    asset_owners_added: int
    deploy_windows_added: int
