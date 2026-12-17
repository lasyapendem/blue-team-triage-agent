"""Phase 4 & Phase 1.1 tests: salted PBKDF2-SHA256, HS256 JWT tokens, RBAC, and route locks."""

import pytest
from sqlalchemy import select

from app.models.auth import UserAccount
from app.services.auth import create_access_token, decode_access_token, hash_password, verify_password


def test_password_hashing_and_jwt_tamper_protection():
    h1 = hash_password("BlueTeam@2026")
    h2 = hash_password("BlueTeam@2026")
    assert h1.startswith("pbkdf2_sha256$120000$")
    assert h1 != h2
    assert "BlueTeam@2026" not in h1
    assert verify_password("BlueTeam@2026", h1) is True
    assert verify_password("BlueTeam@2026", h2) is True
    assert verify_password("WrongPass!", h1) is False

    token = create_access_token(
        subject="lasya@blueteam.local",
        role="Incident Manager",
        user_id=1,
        secret_key="secret-a",
        expire_minutes=30,
    )
    claims = decode_access_token(token, secret_key="secret-a")
    assert claims["sub"] == "lasya@blueteam.local"
    assert claims["role"] == "Incident Manager"

    # Wrong signature / tampered secret must raise PermissionError
    with pytest.raises(PermissionError):
        decode_access_token(token, secret_key="wrong-secret")

    # Tampered payload must raise PermissionError
    p_hdr, p_body, p_sig = token.split(".")
    tampered = f"{p_hdr}.{p_body[:-1]}A.{p_sig}"
    with pytest.raises(PermissionError):
        decode_access_token(tampered, secret_key="secret-a")


def test_register_login_jwt_and_reject_invalid_credentials(client, db_session):
    status_before = client.get("/api/auth/status").json()
    assert status_before["has_users"] is False
    assert status_before["total_users"] == 0

    # Protected routes reject unauthenticated access with 401
    assert client.get("/api/findings").status_code == 401
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/auth/verify?email=lasya@blueteam.local").status_code == 401

    # Unregistered credentials must be rejected
    bad_login = client.post(
        "/api/auth/login",
        json={"email": "anyone@example.com", "password": "anything123"},
    )
    assert bad_login.status_code == 401

    # Register real bootstrap account -> receives JWT and Incident Manager role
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
    assert reg_body["user"]["role"] == "Incident Manager"
    assert reg_body["access_token"].count(".") == 2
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

    # Exact registered credentials succeed and return usable JWT
    good_login = client.post(
        "/api/auth/login",
        json={"email": "lasya@blueteam.local", "password": "StrongPassword!99"},
    )
    assert good_login.status_code == 200
    login_data = good_login.json()
    assert login_data["user"]["full_name"] == "Lasya"
    headers = {"Authorization": f"Bearer {login_data['access_token']}"}

    assert client.get("/api/auth/status").json() == {"has_users": True, "total_users": 1}
    assert client.get("/api/auth/me", headers=headers).json()["email"] == "lasya@blueteam.local"
    assert client.get("/api/auth/verify?email=lasya@blueteam.local", headers=headers).status_code == 200
    assert client.get("/api/auth/verify?email=unknown@blueteam.local", headers=headers).status_code == 404


def test_rbac_viewer_read_only_and_manager_role_promotion(client, manager_headers, viewer_headers):
    # Viewer can read findings, context, and register cleanly
    assert client.get("/api/findings", headers=viewer_headers).status_code == 200
    assert client.get("/api/context/known-ips", headers=viewer_headers).status_code == 200
    assert client.get("/api/register", headers=viewer_headers).status_code == 200

    # Viewer MUST be blocked (403) from mutating context, running simulator, digests, or Break-Glass
    assert client.post("/api/context/seed-defaults", headers=viewer_headers).status_code == 403
    assert (
        client.post("/api/simulate/run", headers=viewer_headers, json={"scenario_key": "root_login"}).status_code == 403
    )
    assert client.post("/api/actions/slack-digest", headers=viewer_headers).status_code == 403
    assert (
        client.post(
            "/api/actions/break-glass/execute",
            headers=viewer_headers,
            json={"finding_uid": "any", "playbook_id": "disable_key", "approval_reason": "test"},
        ).status_code
        == 403
    )

    # Manager lists users and cannot demote the last remaining Incident Manager
    users = client.get("/api/auth/users", headers=manager_headers).json()
    assert len(users) == 2
    manager_user = next(u for u in users if u["role"] == "Incident Manager")
    viewer_user = next(u for u in users if u["role"] == "Viewer")

    assert (
        client.patch(
            f"/api/auth/users/{manager_user['id']}/role",
            headers=manager_headers,
            json={"role": "Viewer"},
        ).status_code
        == 400
    )

    # Promote Viewer -> Incident Manager succeeds
    promoted = client.patch(
        f"/api/auth/users/{viewer_user['id']}/role",
        headers=manager_headers,
        json={"role": "Incident Manager"},
    )
    assert promoted.status_code == 200
    assert promoted.json()["role"] == "Incident Manager"
    # Existing token checks fresh DB role dynamically -> previously Viewer can now run simulator
    assert (
        client.post("/api/simulate/run", headers=viewer_headers, json={"scenario_key": "root_login"}).status_code == 201
    )
