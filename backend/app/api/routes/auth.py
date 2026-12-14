"""Authentication routes for registration and hashed-password sign-in."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.schemas.auth import (
    AuthLoginRequest,
    AuthLoginResponse,
    AuthRegisterRequest,
    AuthStatusResponse,
    AuthUserRead,
)
from app.services.auth import (
    authenticate_user,
    get_auth_status,
    get_user_by_email,
    register_user,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.get("/status", response_model=AuthStatusResponse)
def read_auth_status(db: Session = Depends(get_db)) -> AuthStatusResponse:
    """Return whether at least one operator account has been registered."""
    return AuthStatusResponse(**get_auth_status(db))


@router.post("/register", response_model=AuthLoginResponse, status_code=201)
def register_account(payload: AuthRegisterRequest, db: Session = Depends(get_db)) -> AuthLoginResponse:
    """Create a new console account with a salted PBKDF2-SHA256 hashed password."""
    try:
        user = register_user(db, payload)
        return AuthLoginResponse(
            user=AuthUserRead.model_validate(user),
            message="Account created and password hashed securely.",
        )
    except FileExistsError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/login", response_model=AuthLoginResponse)
def login_account(payload: AuthLoginRequest, db: Session = Depends(get_db)) -> AuthLoginResponse:
    """Verify email and password against stored salted PBKDF2-SHA256 password hash."""
    try:
        user = authenticate_user(db, payload)
        return AuthLoginResponse(
            user=AuthUserRead.model_validate(user),
            message="Signed in successfully.",
        )
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


@router.get("/verify", response_model=AuthUserRead)
def verify_registered_user(email: str = Query(..., min_length=3), db: Session = Depends(get_db)) -> AuthUserRead:
    """Verify that a cached browser email belongs to an active registered account."""
    user = get_user_by_email(db, email)
    if not user or not user.is_active:
        raise HTTPException(status_code=404, detail="Registered account not found.")
    return AuthUserRead.model_validate(user)
