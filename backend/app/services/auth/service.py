"""Database-backed user registration and credential verification services."""

import re

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.auth import UserAccount
from app.schemas.auth import AuthLoginRequest, AuthRegisterRequest
from app.services.auth.security import hash_password, verify_password

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _normalize_email(email: str) -> str:
    return email.strip().lower()


def get_auth_status(db: Session) -> dict[str, int | bool]:
    total = db.scalar(select(func.count()).select_from(UserAccount)) or 0
    return {"has_users": total > 0, "total_users": int(total)}


def get_user_by_email(db: Session, email: str) -> UserAccount | None:
    normalized = _normalize_email(email)
    return db.scalar(select(UserAccount).where(UserAccount.email == normalized))


def register_user(db: Session, payload: AuthRegisterRequest) -> UserAccount:
    normalized_email = _normalize_email(payload.email)
    if not EMAIL_REGEX.match(normalized_email):
        raise ValueError("Please enter a valid work email address.")

    if len(payload.password.strip()) < 6:
        raise ValueError("Password must be at least 6 characters.")

    existing = get_user_by_email(db, normalized_email)
    if existing:
        raise FileExistsError("An account with this email is already registered.")

    full_name = payload.full_name.strip() or normalized_email.split("@")[0]
    account = UserAccount(
        email=normalized_email,
        full_name=full_name,
        role="Incident Manager",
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
