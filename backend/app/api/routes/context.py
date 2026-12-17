"""Context Store API routes (Known IPs, Asset Owners, Deploy Windows)."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_incident_manager
from app.database.session import get_db
from app.models.auth import UserAccount
from app.schemas.context import (
    AssetOwnerCreate,
    AssetOwnerRead,
    DeployWindowRead,
    KnownIpCreate,
    KnownIpRead,
    SeedDefaultsResponse,
)
from app.services.context_store import (
    create_asset_owner,
    create_known_ip,
    delete_asset_owner,
    delete_known_ip,
    list_asset_owners,
    list_deploy_windows,
    list_known_ips,
    seed_default_context,
)

router = APIRouter(prefix="/context", tags=["Context Store"])


@router.get("/known-ips", response_model=list[KnownIpRead])
def get_known_ips(
    _user: UserAccount = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[KnownIpRead]:
    return [KnownIpRead.model_validate(item) for item in list_known_ips(db)]


@router.post("/known-ips", response_model=KnownIpRead, status_code=201)
def add_known_ip(
    payload: KnownIpCreate,
    _manager: UserAccount = Depends(require_incident_manager),
    db: Session = Depends(get_db),
) -> KnownIpRead:
    try:
        return KnownIpRead.model_validate(create_known_ip(db, payload))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/known-ips/{ip_id}")
def remove_known_ip(
    ip_id: int,
    _manager: UserAccount = Depends(require_incident_manager),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    if not delete_known_ip(db, ip_id):
        raise HTTPException(status_code=404, detail=f"Known IP {ip_id} not found.")
    return {"deleted": ip_id}


@router.get("/asset-owners", response_model=list[AssetOwnerRead])
def get_asset_owners(
    _user: UserAccount = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[AssetOwnerRead]:
    return [AssetOwnerRead.model_validate(item) for item in list_asset_owners(db)]


@router.post("/asset-owners", response_model=AssetOwnerRead, status_code=201)
def add_asset_owner(
    payload: AssetOwnerCreate,
    _manager: UserAccount = Depends(require_incident_manager),
    db: Session = Depends(get_db),
) -> AssetOwnerRead:
    try:
        return AssetOwnerRead.model_validate(create_asset_owner(db, payload))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/asset-owners/{owner_id}")
def remove_asset_owner(
    owner_id: int,
    _manager: UserAccount = Depends(require_incident_manager),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    if not delete_asset_owner(db, owner_id):
        raise HTTPException(status_code=404, detail=f"Asset owner {owner_id} not found.")
    return {"deleted": owner_id}


@router.get("/deploy-windows", response_model=list[DeployWindowRead])
def get_deploy_windows(
    _user: UserAccount = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[DeployWindowRead]:
    return [DeployWindowRead.model_validate(item) for item in list_deploy_windows(db)]


@router.post("/seed-defaults", response_model=SeedDefaultsResponse, status_code=201)
def seed_defaults(
    _manager: UserAccount = Depends(require_incident_manager),
    db: Session = Depends(get_db),
) -> SeedDefaultsResponse:
    return seed_default_context(db)
