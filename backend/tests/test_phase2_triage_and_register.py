"""Phase 2 tests: Context enrichment, deterministic P1/P2/P3 scoring, Ollama fallback, and hash-chained WORM register."""

import httpx

from app.models.actions import IncidentRegisterEntry


def test_context_downgrade_to_p3_during_active_bitbucket_deploy(client, manager_headers, monkeypatch):
    # Force fast offline fallback
    monkeypatch.setattr("app.services.triage.summarizer.httpx.post", lambda *a, **k: (_ for _ in ()).throw(httpx.ConnectError("offline")))

    client.post("/api/context/seed-defaults", headers=manager_headers)
    # Start active Bitbucket pipeline for payout-service from trusted runner IP 34.199.54.11
    client.post(
        "/api/webhooks/bitbucket",
        headers=manager_headers,
        json={
            "repository_slug": "payout-service",
            "pipeline_uuid": "{pipe-active-1}",
            "build_number": 501,
            "state": "IN_PROGRESS",
            "actor_name": "lasya.dev",
            "runner_ip": "34.199.54.11",
        },
    )

    resp = client.post(
        "/api/ingest/eventbridge",
        headers=manager_headers,
        json={
            "rule_name": "iam_change",
            "source_ip": "34.199.54.11",
            "actor": "bitbucket-deploy",
            "service_name": "payout-service",
            "summary": "Updated ECS task role during Bitbucket pipeline #501.",
        },
    )
    assert resp.status_code == 201
    triage = resp.json()["triage_result"]
    assert triage["severity_score"] == "P3"
    assert triage["matched_rule"] == "expected_deploy_activity"
    assert triage["deploy_status"] == "active_deploy"
    assert triage["ip_status"] == "trusted_known_ip"
    assert triage["recommended_channel"] == "slack_digest"
    assert triage["generation_mode"] == "deterministic_fallback"


def test_p1_escalations_p2_inspector_and_hash_chain_tamper_detection(client, manager_headers, db_session, monkeypatch):
    monkeypatch.setattr("app.services.triage.summarizer.httpx.post", lambda *a, **k: (_ for _ in ()).throw(httpx.ConnectError("offline")))
    client.post("/api/context/seed-defaults", headers=manager_headers)

    # 1. Deploy key outside Bitbucket pipeline from untrusted IP -> P1 + disable_key
    p1_key = client.post(
        "/api/ingest/eventbridge",
        headers=manager_headers,
        json={
            "rule_name": "deploy_key_outside_pipeline",
            "source_ip": "203.0.113.99",
            "actor": "bitbucket-deploy",
            "access_key_id": "AKIAIOSFODNN7EXAMPLE",
            "service_name": "payout-service",
            "summary": "Deploy key invoked ECS UpdateService from unknown IP.",
        },
    ).json()
    assert p1_key["triage_result"]["severity_score"] == "P1"
    assert p1_key["triage_result"]["recommended_break_glass"] == "disable_key"
    assert p1_key["triage_result"]["is_pci_scope"] is True

    # 2. Root login even from office VPN -> ALWAYS P1
    p1_root = client.post(
        "/api/ingest/eventbridge",
        headers=manager_headers,
        json={
            "rule_name": "root_login",
            "source_ip": "10.20.1.5",
            "actor": "root",
            "summary": "AWS root account console sign-in.",
        },
    ).json()
    assert p1_root["triage_result"]["severity_score"] == "P1"
    assert p1_root["triage_result"]["matched_rule"] == "root_login"

    # 3. WAF spike targeting PCI payout-service -> P1 + pause_payouts
    p1_waf = client.post(
        "/api/ingest/eventbridge",
        headers=manager_headers,
        json={
            "rule_name": "waf_spike",
            "source_ip": "198.51.100.222",
            "service_name": "payout-service",
            "summary": "High-volume credential stuffing spike targeting payout API.",
        },
    ).json()
    assert p1_waf["triage_result"]["severity_score"] == "P1"
    assert p1_waf["triage_result"]["recommended_break_glass"] == "pause_payouts"

    # 4. Inspector CRITICAL CVE via ASFF -> P2
    p2_cve = client.post(
        "/api/ingest/asff",
        headers=manager_headers,
        json={
            "SchemaVersion": "2018-10-08",
            "Id": "arn:aws:inspector2:us-east-1:123456789012:finding/cve-2026-9999",
            "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/inspector",
            "Types": ["Software and Configuration Checks/Vulnerabilities/CVE"],
            "Severity": {"Label": "CRITICAL", "Normalized": 90},
            "Title": "CVE-2026-9999 in payout-service ECR image",
            "Description": "OpenSSL critical vulnerability in container image.",
            "Resources": [{"Type": "AwsEcrContainerImage", "Id": "arn:aws:ecr:us-east-1:123:repository/payout-service"}],
        },
    ).json()[0]
    assert p2_cve["triage_result"]["severity_score"] == "P2"
    assert p2_cve["triage_result"]["matched_rule"] == "inspector_critical_cve"

    # Verify Incident Register hash chain integrity
    verify_ok = client.get("/api/register/verify", headers=manager_headers).json()
    assert verify_ok["valid"] is True
    assert verify_ok["total_entries"] == 4

    # Simulate direct DB tampering and verify chain catches it immediately
    first_entry = db_session.query(IncidentRegisterEntry).order_by(IncidentRegisterEntry.id.asc()).first()
    first_entry.summary = "Tampered summary"
    # Note: canonical_payload_json holds original summary; tampering record_hash or canonical payload must break chain
    first_entry.canonical_payload_json = first_entry.canonical_payload_json.replace("P1", "P3")
    db_session.commit()

    verify_broken = client.get("/api/register/verify", headers=manager_headers).json()
    assert verify_broken["valid"] is False
    assert verify_broken["broken_incident_uid"] == first_entry.incident_uid
