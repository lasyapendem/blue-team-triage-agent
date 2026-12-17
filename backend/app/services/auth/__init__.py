"""Authentication service exports."""

from app.services.auth.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_hmac_sha256_signature,
    verify_password,
)
from app.services.auth.service import (
    ROLE_INCIDENT_MANAGER,
    ROLE_VIEWER,
    authenticate_user,
    get_auth_status,
    get_user_by_email,
    get_user_by_id,
    issue_user_token,
    list_users,
    register_user,
    update_user_role,
)

__all__ = [
    "ROLE_INCIDENT_MANAGER",
    "ROLE_VIEWER",
    "create_access_token",
    "decode_access_token",
    "hash_password",
    "verify_hmac_sha256_signature",
    "verify_password",
    "get_auth_status",
    "get_user_by_email",
    "get_user_by_id",
    "issue_user_token",
    "list_users",
    "register_user",
    "authenticate_user",
    "update_user_role",
]
