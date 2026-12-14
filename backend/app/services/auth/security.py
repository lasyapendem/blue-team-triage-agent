"""Salted PBKDF2-HMAC-SHA256 password hashing and constant-time verification."""

import hashlib
import hmac
import secrets

ALGORITHM = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 120_000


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
