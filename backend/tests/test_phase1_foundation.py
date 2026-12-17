"""Phase 1 tests: health check, Context Store CRUD, HMAC webhooks, ASFF & EventBridge ingestion."""

import json

from tests.conftest import sign_hmac_sha256


def test_health_and_safe_defaults(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["database_connected"] is True
    assert data["database_backend"] == "sqlite"
    assert data["alert_dry_run"] is True
    assert data["alert_cooldown_minutes"] == 15
    assert data["p3_digest_schedule_enabled"] is False
    assert data["rbac_enforced"] is True
    assert data["break_glass_live_enabled"] is False


def test_context_store_crud_and_bitbucket_deploy_webhook(client, manager_headers):
    # Protected context endpoints reject unauthenticated requests
    assert client.post("/api/context/seed-defaults").status_code == 401

    seed = client.post("/api/context/seed-defaults", headers=manager_headers)
    assert seed.status_code == 201
    assert seed.json()["known_ips_added"] == 3
    assert seed.json()["asset_owners_added"] == 3

    add_ip = client.post(
        "/api/context/known-ips",
        headers=manager_headers,
        json={"cidr_or_ip": "10.99.1.5", "label": "Bastion Host", "category": "office_vpn", "trusted": True},
    )
    assert add_ip.status_code == 201
    assert add_ip.json()["cidr_or_ip"] == "10.99.1.5/32"

    bad_ip = client.post(
        "/api/context/known-ips",
        headers=manager_headers,
        json={"cidr_or_ip": "not-an-ip", "label": "Invalid"},
    )
    assert bad_ip.status_code == 400

    # Bitbucket start via signed HMAC-SHA256 webhook
    start_body = json.dumps(
        {
            "repository_slug": "payout-service",
            "pipeline_uuid": "{pipe-100}",
            "build_number": 100,
            "state": "IN_PROGRESS",
            "actor_name": "lasya.dev",
            "runner_ip": "34.199.54.11",
        }
    ).encode("utf-8")

    # Bad HMAC must fail with 401
    bad_sig_resp = client.post(
        "/api/webhooks/bitbucket",
        content=start_body,
        headers={"Content-Type": "application/json", "X-Hub-Signature-256": "sha256=deadbeef"},
    )
    assert bad_sig_resp.status_code == 401

    bb_start = client.post(
        "/api/webhooks/bitbucket",
        content=start_body,
        headers={
            "Content-Type": "application/json",
            "X-Hub-Signature-256": sign_hmac_sha256(start_body, "pytest-bitbucket-hmac-secret"),
        },
    )
    assert bb_start.status_code == 201
    assert bb_start.json()["state"] == "IN_PROGRESS"

    # Bitbucket finish via operator JWT (Context Store UI simulate flow)
    bb_end = client.post(
        "/api/webhooks/bitbucket",
        headers=manager_headers,
        json={
            "repository_slug": "payout-service",
            "pipeline_uuid": "{pipe-100}",
            "state": "SUCCESSFUL",
        },
    )
    assert bb_end.status_code == 201
    assert bb_end.json()["state"] == "SUCCESSFUL"
    assert bb_end.json()["ended_at"] is not None


def test_asff_and_eventbridge_ingestion(client, manager_headers):
    asff_payload = {
        "SchemaVersion": "2018-10-08",
        "Id": "arn:aws:guardduty:us-east-1:123456789012:detector/abc/finding/001",
        "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/guardduty",
        "Types": ["TTPs/UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS"],
        "Severity": {"Label": "HIGH", "Normalized": 80},
        "Title": "Deploy key AKIAIOSFODNN7EXAMPLE used outside AWS",
        "Description": "Unusual API call from 198.51.100.50 against payout-service.",
        "Resources": [
            {
                "Type": "AwsIamAccessKey",
                "Id": "arn:aws:iam::123456789012:user/bitbucket-deploy",
                "Region": "us-east-1",
                "Details": {
                    "AwsIamAccessKey": {
                        "UserName": "bitbucket-deploy",
                        "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
                    }
                },
            }
        ],
    }

    # Unauthenticated ingestion must be rejected with 401
    assert client.post("/api/ingest/asff", json=asff_payload).status_code == 401
    assert (
        client.post("/api/ingest/asff", json=asff_payload, headers={"X-API-Key": "wrong-key"}).status_code == 401
    )

    # Valid X-API-Key succeeds
    resp = client.post(
        "/api/ingest/asff",
        json=asff_payload,
        headers={"X-API-Key": "pytest-ingest-api-key"},
    )
    assert resp.status_code == 201
    findings = resp.json()
    assert len(findings) == 1
    f = findings[0]
    assert f["source_detector"] == "guardduty"
    assert f["source_ip"] == "198.51.100.50"
    assert f["access_key_id"] == "AKIAIOSFODNN7EXAMPLE"
    assert f["service_name"] == "payout-service"

    # EventBridge ingestion via signed HMAC-SHA256 webhook
    eb_bytes = json.dumps(
        {
            "rule_name": "root_login",
            "source_ip": "203.0.113.44",
            "actor": "root",
            "summary": "AWS Console root login observed from external IP.",
        }
    ).encode("utf-8")
    eb_resp = client.post(
        "/api/ingest/eventbridge",
        content=eb_bytes,
        headers={
            "Content-Type": "application/json",
            "X-Hub-Signature-256": sign_hmac_sha256(eb_bytes, "pytest-ingest-hmac-secret"),
        },
    )
    assert eb_resp.status_code == 201
    assert eb_resp.json()["source_detector"] == "eventbridge"

    all_findings = client.get("/api/findings", headers=manager_headers).json()
    assert len(all_findings) == 2
