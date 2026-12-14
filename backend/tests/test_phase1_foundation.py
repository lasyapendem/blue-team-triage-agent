"""Phase 1 tests: health check, Context Store CRUD, Bitbucket webhooks, ASFF & EventBridge ingestion."""


def test_health_and_safe_defaults(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["database_connected"] is True
    assert data["alert_dry_run"] is True
    assert data["break_glass_live_enabled"] is False


def test_context_store_crud_and_bitbucket_deploy_webhook(client):
    seed = client.post("/api/context/seed-defaults")
    assert seed.status_code == 201
    assert seed.json()["known_ips_added"] == 3
    assert seed.json()["asset_owners_added"] == 3

    add_ip = client.post(
        "/api/context/known-ips",
        json={"cidr_or_ip": "10.99.1.5", "label": "Bastion Host", "category": "office_vpn", "trusted": True},
    )
    assert add_ip.status_code == 201
    assert add_ip.json()["cidr_or_ip"] == "10.99.1.5/32"

    bad_ip = client.post(
        "/api/context/known-ips",
        json={"cidr_or_ip": "not-an-ip", "label": "Invalid"},
    )
    assert bad_ip.status_code == 400

    # Bitbucket start -> IN_PROGRESS then finish -> SUCCESSFUL
    bb_start = client.post(
        "/api/webhooks/bitbucket",
        json={
            "repository_slug": "payout-service",
            "pipeline_uuid": "{pipe-100}",
            "build_number": 100,
            "state": "IN_PROGRESS",
            "actor_name": "lasya.dev",
            "runner_ip": "34.199.54.11",
        },
    )
    assert bb_start.status_code == 201
    assert bb_start.json()["state"] == "IN_PROGRESS"

    bb_end = client.post(
        "/api/webhooks/bitbucket",
        json={
            "repository_slug": "payout-service",
            "pipeline_uuid": "{pipe-100}",
            "state": "SUCCESSFUL",
        },
    )
    assert bb_end.status_code == 201
    assert bb_end.json()["state"] == "SUCCESSFUL"
    assert bb_end.json()["ended_at"] is not None


def test_asff_and_eventbridge_ingestion(client):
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
    resp = client.post("/api/ingest/asff", json=asff_payload)
    assert resp.status_code == 201
    findings = resp.json()
    assert len(findings) == 1
    f = findings[0]
    assert f["source_detector"] == "guardduty"
    assert f["source_ip"] == "198.51.100.50"
    assert f["access_key_id"] == "AKIAIOSFODNN7EXAMPLE"
    assert f["service_name"] == "payout-service"

    eb_resp = client.post(
        "/api/ingest/eventbridge",
        json={
            "rule_name": "root_login",
            "source_ip": "203.0.113.44",
            "actor": "root",
            "summary": "AWS Console root login observed from external IP.",
        },
    )
    assert eb_resp.status_code == 201
    assert eb_resp.json()["source_detector"] == "eventbridge"

    all_findings = client.get("/api/findings").json()
    assert len(all_findings) == 2
