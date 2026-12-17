"""Database-backed user registration, RBAC roles, and JWT session issuance."""

import re

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.auth import UserAccount
from app.schemas.auth import AuthLoginRequest, AuthRegisterRequest
from app.services.auth.security import create_access_token, hash_password, verify_password

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ROLE_INCIDENT_MANAGER = "Incident Manager"
ROLE_VIEWER = "Viewer"
VALID_ROLES = {ROLE_INCIDENT_MANAGER, ROLE_VIEWER}


def _normalize_email(email: str) -> str:
    return email.strip().lower()


def get_auth_status(db: Session) -> dict[str, int | bool]:
    total = db.scalar(select(func.count()).select_from(UserAccount)) or 0
    return {"has_users": total > 0, "total_users": int(total)}


def get_user_by_email(db: Session, email: str) -> UserAccount | None:
    normalized = _normalize_email(email)
    return db.scalar(select(UserAccount).where(UserAccount.email == normalized))


def get_user_by_id(db: Session, user_id: int) -> UserAccount | None:
    return db.scalar(select(UserAccount).where(UserAccount.id == user_id))


def list_users(db: Session) -> list[UserAccount]:
    return list(db.scalars(select(UserAccount).order_by(UserAccount.id.asc())).all())


def issue_user_token(user: UserAccount) -> str:
    settings = get_settings()
    return create_access_token(
        subject=user.email,
        role=user.role,
        user_id=user.id,
        secret_key=settings.auth_secret_key,
        expire_minutes=settings.auth_token_expire_minutes,
    )


def register_user(db: Session, payload: AuthRegisterRequest) -> UserAccount:
    normalized_email = _normalize_email(payload.email)
    if not EMAIL_REGEX.match(normalized_email):
        raise ValueError("Please enter a valid work email address.")

    if len(payload.password.strip()) < 6:
        raise ValueError("Password must be at least 6 characters.")

    existing = get_user_by_email(db, normalized_email)
    if existing:
        raise FileExistsError("An account with this email is already registered.")

    total_users = db.scalar(select(func.count()).select_from(UserAccount)) or 0
    settings = get_settings()

    # First bootstrap operator is always Incident Manager; in production subsequent self-signups default to Viewer.
    if total_users == 0:
        assigned_role = ROLE_INCIDENT_MANAGER
    elif settings.app_env.strip().lower() == "production":
        assigned_role = ROLE_VIEWER
    else:
        assigned_role = payload.role if payload.role in VALID_ROLES else ROLE_VIEWER

    full_name = payload.full_name.strip() or normalized_email.split("@")[0]
    account = UserAccount(
        email=normalized_email,
        full_name=full_name,
        role=assigned_role,
        password_hash=hash_password(payload.password),
        is_active=True,
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account


def authenticate_user(db: Session, payload: AuthLoginRequest) -> UserAccount:
    normalized_email = _normalize_email(payload.email)
    account = get_user_by_email(db, normalized_email)

    # Run PBKDF2 even if user does not exist to keep timing uniform
    candidate_hash = account.password_hash if account else hash_password("dummy-timing-guard")
    valid = verify_password(payload.password, candidate_hash)

    if not account or not account.is_active or not valid:
        raise PermissionError("Invalid email or password.")
    return account


def update_user_role(db: Session, *, user_id: int, new_role: str) -> UserAccount:
    if new_role not in VALID_ROLES:
        raise ValueError(f"Unsupported role '{new_role}'.")
    target = get_user_by_id(db, user_id)
    if not target:
        raise LookupError(f"User {user_id} not found.")

    if target.role == ROLE_INCIDENT_MANAGER and new_role != ROLE_INCIDENT_MANAGER:
        active_managers = (
            db.scalar(
                select(func.count())
                .select_from(UserAccount)
                .where(UserAccount.role == ROLE_INCIDENT_MANAGER, UserAccount.is_active.is_(True))
            )
            or 0
        )
        if active_managers <= 1:
            raise ValueError("At least one active Incident Manager account must remain.")

    target.role = new_role
    db.commit()
    db.refresh(target)
    return target
