"""Phase 4 tests: salted PBKDF2-SHA256 password storage, registration, and login verification."""

from sqlalchemy import select

from app.models.auth import UserAccount
from app.services.auth import hash_password, verify_password


def test_password_hashing_uses_unique_salts_and_verifies():
    h1 = hash_password("BlueTeam@2026")
    h2 = hash_password("BlueTeam@2026")
    assert h1.startswith("pbkdf2_sha256$120000$")
    assert h1 != h2
    assert "BlueTeam@2026" not in h1
    assert verify_password("BlueTeam@2026", h1) is True
    assert verify_password("BlueTeam@2026", h2) is True
    assert verify_password("WrongPass!", h1) is False


def test_register_login_and_reject_invalid_credentials(client, db_session):
    status_before = client.get("/api/auth/status").json()
    assert status_before["has_users"] is False
    assert status_before["total_users"] == 0

    # Unregistered credentials must be rejected
    bad_login = client.post(
        "/api/auth/login",
        json={"email": "anyone@example.com", "password": "anything123"},
    )
    assert bad_login.status_code == 401

    # Register real account
    reg = client.post(
        "/api/auth/register",
        json={
            "email": "Lasya@BlueTeam.local",
            "full_name": "Lasya",
            "password": "StrongPassword!99",
        },
    )
    assert reg.status_code == 201
    reg_body = reg.json()
    assert reg_body["user"]["email"] == "lasya@blueteam.local"
    assert "password_hash" not in reg_body["user"]

    # Confirm SQLite row stores PBKDF2 hash, never plaintext
    row = db_session.scalar(select(UserAccount).where(UserAccount.email == "lasya@blueteam.local"))
    assert row is not None
    assert row.password_hash.startswith("pbkdf2_sha256$120000$")
    assert "StrongPassword!99" not in row.password_hash

    # Duplicate email registration must return 409 Conflict
    dup = client.post(
        "/api/auth/register",
        json={
            "email": "lasya@blueteam.local",
            "full_name": "Duplicate",
            "password": "AnotherPassword!1",
        },
    )
    assert dup.status_code == 409

    # Wrong password must be rejected with 401
    wrong_pw = client.post(
        "/api/auth/login",
        json={"email": "lasya@blueteam.local", "password": "WrongPassword!1"},
    )
    assert wrong_pw.status_code == 401

    # Exact registered credentials succeed
    good_login = client.post(
        "/api/auth/login",
        json={"email": "lasya@blueteam.local", "password": "StrongPassword!99"},
    )
    assert good_login.status_code == 200
    assert good_login.json()["user"]["full_name"] == "Lasya"

    # Auth status & session verify endpoints agree
    assert client.get("/api/auth/status").json() == {"has_users": True, "total_users": 1}
    assert client.get("/api/auth/verify?email=lasya@blueteam.local").status_code == 200
    assert client.get("/api/auth/verify?email=unknown@blueteam.local").status_code == 404
