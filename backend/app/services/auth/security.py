"""Salted PBKDF2-HMAC-SHA256 password hashing, HS256 JWT tokens, and HMAC verification."""

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

ALGORITHM = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 120_000


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(f"{segment}{padding}".encode("ascii"))


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using a random per-user 16-byte salt and PBKDF2-SHA256."""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        plain_password.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS,
    ).hex()
    return f"{ALGORITHM}${PBKDF2_ITERATIONS}${salt}${digest}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    """Verify plaintext password against stored PBKDF2-SHA256 hash using constant-time compare."""
    try:
        alg, iter_str, salt, expected_hex = stored_hash.split("$", 3)
        if alg != ALGORITHM:
            return False
        iterations = int(iter_str)
    except ValueError:
        return False

    computed_hex = hashlib.pbkdf2_hmac(
        "sha256",
        plain_password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
    ).hex()
    return hmac.compare_digest(computed_hex, expected_hex)


def create_access_token(
    *,
    subject: str,
    role: str,
    user_id: int,
    secret_key: str,
    expire_minutes: int = 480,
) -> str:
    """Create a signed RFC 7519 HS256 JWT token without external dependencies."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": subject,
        "uid": user_id,
        "role": role,
        "iat": now,
        "exp": now + max(1, expire_minutes) * 60,
    }
    encoded_header = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    encoded_payload = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{encoded_header}.{encoded_payload}".encode("ascii")
    sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{encoded_header}.{encoded_payload}.{_b64url_encode(sig)}"


def decode_access_token(token: str, *, secret_key: str) -> dict[str, Any]:
    """Verify HS256 signature and expiration of a Bearer JWT token."""
    try:
        parts = token.strip().split(".")
        if len(parts) != 3:
            raise PermissionError("Invalid or expired session token.")
        encoded_header, encoded_payload, encoded_sig = parts
        header = json.loads(_b64url_decode(encoded_header))
        if header.get("alg") != "HS256":
            raise PermissionError("Unsupported token signing algorithm.")

        signing_input = f"{encoded_header}.{encoded_payload}".encode("ascii")
        expected_sig = _b64url_encode(
            hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
        )
        if not hmac.compare_digest(encoded_sig, expected_sig):
            raise PermissionError("Invalid session token signature.")

        payload = json.loads(_b64url_decode(encoded_payload))
    except PermissionError:
        raise
    except Exception as exc:
        raise PermissionError("Malformed session token.") from exc

    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or int(exp) <= int(time.time()):
        raise PermissionError("Session token has expired. Please sign in again.")
    if not payload.get("sub"):
        raise PermissionError("Session token missing subject claim.")
    return payload


def verify_hmac_sha256_signature(*, body: bytes, signature_header: str, secret: str) -> bool:
    """Validate an incoming webhook HMAC-SHA256 header ('sha256=<hex>' or raw hex)."""
    if not secret or not signature_header:
        return False
    provided = signature_header.strip()
    if provided.lower().startswith("sha256="):
        provided = provided.split("=", 1)[1].strip()
    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(provided.lower(), expected.lower())
