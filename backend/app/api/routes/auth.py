"""Authentication routes for registration, JWT login, session check, and RBAC."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_incident_manager
from app.database.session import get_db
from app.models.auth import UserAccount
from app.schemas.auth import (
    AuthLoginRequest,
    AuthLoginResponse,
    AuthRegisterRequest,
    AuthRoleUpdateRequest,
    AuthStatusResponse,
    AuthUserRead,
)
from app.services.auth import (
    authenticate_user,
    get_auth_status,
    get_user_by_email,
    issue_user_token,
    list_users,
    register_user,
    update_user_role,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.get("/status", response_model=AuthStatusResponse)
def read_auth_status(db: Session = Depends(get_db)) -> AuthStatusResponse:
    """Return whether at least one operator account has been registered."""
    return AuthStatusResponse(**get_auth_status(db))


@router.post("/register", response_model=AuthLoginResponse, status_code=201)
def register_account(payload: AuthRegisterRequest, db: Session = Depends(get_db)) -> AuthLoginResponse:
    """Create a new console account with salted PBKDF2-SHA256 hashing and return a signed JWT."""
    try:
        user = register_user(db, payload)
        token = issue_user_token(user)
        return AuthLoginResponse(
            access_token=token,
            user=AuthUserRead.model_validate(user),
            message="Account created, password hashed securely, and session token issued.",
        )
    except FileExistsError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/login", response_model=AuthLoginResponse)
def login_account(payload: AuthLoginRequest, db: Session = Depends(get_db)) -> AuthLoginResponse:
    """Verify email and password against PBKDF2-SHA256 hash and issue a signed JWT."""
    try:
        user = authenticate_user(db, payload)
        token = issue_user_token(user)
        return AuthLoginResponse(
            access_token=token,
            user=AuthUserRead.model_validate(user),
            message="Signed in successfully.",
        )
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


@router.get("/me", response_model=AuthUserRead)
def read_current_session(current_user: UserAccount = Depends(get_current_user)) -> AuthUserRead:
    """Return the authenticated operator's profile from a verified Bearer JWT."""
    return AuthUserRead.model_validate(current_user)


@router.get("/verify", response_model=AuthUserRead)
def verify_registered_user(
    email: str = Query(..., min_length=3),
    current_user: UserAccount = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AuthUserRead:
    """Verify a user account exists while requiring an active authenticated session."""
    if current_user.email != email.strip().lower() and current_user.role != "Incident Manager":
        raise HTTPException(status_code=403, detail="Insufficient permissions to query other accounts.")
    user = get_user_by_email(db, email)
    if not user or not user.is_active:
        raise HTTPException(status_code=404, detail="Registered account not found.")
    return AuthUserRead.model_validate(user)


@router.get("/users", response_model=list[AuthUserRead])
def read_console_users(
    _manager: UserAccount = Depends(require_incident_manager),
    db: Session = Depends(get_db),
) -> list[AuthUserRead]:
    """List registered console operators and their RBAC roles (Incident Manager only)."""
    return [AuthUserRead.model_validate(u) for u in list_users(db)]


@router.patch("/users/{user_id}/role", response_model=AuthUserRead)
def change_user_role(
    user_id: int,
    payload: AuthRoleUpdateRequest,
    _manager: UserAccount = Depends(require_incident_manager),
    db: Session = Depends(get_db),
) -> AuthUserRead:
    """Promote or demote a console user's RBAC role (Incident Manager only)."""
    try:
        updated = update_user_role(db, user_id=user_id, new_role=payload.role)
        return AuthUserRead.model_validate(updated)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
