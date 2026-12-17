"""Phase 3 verification tests: Alerting, Cooldown Dedup, Guarded Break-Glass SSM, and Simulator Scenarios."""

import httpx

from app.core.config import get_settings


def test_simulator_run_all_six_scenarios_and_dry_run_alerts(client, manager_headers):
    scenarios_resp = client.get("/api/simulate/scenarios", headers=manager_headers)
    assert scenarios_resp.status_code == 200
    scenarios = scenarios_resp.json()
    assert len(scenarios) == 6
    expected_by_key = {item["key"]: item["expected_severity"] for item in scenarios}

    run_all_resp = client.post("/api/simulate/run-all", headers=manager_headers)
    assert run_all_resp.status_code == 201
    findings = run_all_resp.json()
    assert len(findings) == 6

    actual_by_rule = {f["triage_result"]["matched_rule"]: f for f in findings}
    assert actual_by_rule["deploy_key_outside_pipeline"]["triage_result"]["severity_score"] == expected_by_key["deploy_key_outside_pipeline"]
    assert actual_by_rule["expected_deploy_activity"]["triage_result"]["severity_score"] == expected_by_key["expected_deploy_iam_change"]
    assert actual_by_rule["guardduty_runtime_critical"]["triage_result"]["severity_score"] == expected_by_key["guardduty_fargate_anomaly"]
    assert actual_by_rule["root_login"]["triage_result"]["severity_score"] == expected_by_key["root_login"]
    assert actual_by_rule["waf_attack_payouts"]["triage_result"]["severity_score"] == expected_by_key["waf_payout_spike"]
    assert actual_by_rule["inspector_critical_cve"]["triage_result"]["severity_score"] == expected_by_key["inspector_ecr_cve"]

    # P1/P2 (5 scenarios) should create dry-run immediate phone page alerts; P3 (1 scenario) waits for Slack digest
    alerts_resp = client.get("/api/actions/alerts", headers=manager_headers)
    assert alerts_resp.status_code == 200
    alerts = alerts_resp.json()
    assert len(alerts) == 5
    assert all(a["status"] == "dry_run" for a in alerts)
    assert all(a["severity_score"] in {"P1", "P2"} for a in alerts)

    # Trigger P3 Slack digest batching and confirm it includes the downgraded P3 finding
    digest_resp = client.post("/api/actions/slack-digest", headers=manager_headers)
    assert digest_resp.status_code == 201
    digest = digest_resp.json()
    assert digest["channel"] == "slack_digest"
    assert digest["severity_score"] == "P3"
    assert digest["status"] == "dry_run"
    p3_uid = actual_by_rule["expected_deploy_activity"]["finding_uid"]
    assert p3_uid in digest["message_preview"]


def test_break_glass_requires_approval_and_logs_dry_run_to_worm_register(client, manager_headers):
    playbooks_resp = client.get("/api/actions/break-glass/playbooks", headers=manager_headers)
    assert playbooks_resp.status_code == 200
    playbooks = playbooks_resp.json()
    assert {p["playbook_id"] for p in playbooks} == {"waf_block_all", "pause_payouts", "disable_key", "scale_to_0"}

    sim_resp = client.post("/api/simulate/run", headers=manager_headers, json={"scenario_key": "deploy_key_outside_pipeline"})
    assert sim_resp.status_code == 201
    finding_uid = sim_resp.json()["finding_uid"]

    # Missing approval reason must be rejected with HTTP 400
    bad_resp = client.post(
        "/api/actions/break-glass/execute",
        headers=manager_headers,
        json={
            "finding_uid": finding_uid,
            "playbook_id": "disable_key",
            "approval_reason": "   ",
        },
    )
    assert bad_resp.status_code == 400

    # Invalid playbook must be rejected with HTTP 400
    bad_pb_resp = client.post(
        "/api/actions/break-glass/execute",
        headers=manager_headers,
        json={
            "finding_uid": finding_uid,
            "playbook_id": "delete_vpc",
            "approval_reason": "Trying unknown playbook",
        },
    )
    assert bad_pb_resp.status_code == 400

    # Valid approval ignores client-spoofed approved_by and stamps verified JWT operator identity
    exec_resp = client.post(
        "/api/actions/break-glass/execute",
        headers=manager_headers,
        json={
            "finding_uid": finding_uid,
            "playbook_id": "disable_key",
            "approved_by": "Spoofed-Fake-User",
            "approval_reason": "Deploy key AKIAIOSFODNN7EXAMPLE used from untrusted IP 203.0.113.77",
        },
    )
    assert exec_resp.status_code == 201
    action = exec_resp.json()
    assert action["approved_by"] == "Lasya Manager (lasya.manager@blueteam.local)"
    assert action["execution_mode"] == "dry_run"
    assert action["status"] == "simulated_ok"
    assert action["playbook_id"] == "disable_key"
    assert action["target_resource"] == "AKIAIOSFODNN7EXAMPLE"
    assert action["ssm_command_payload"]["DocumentName"] == "BlueTeam-DisableIamAccessKey"

    history_resp = client.get("/api/actions/break-glass/history", headers=manager_headers)
    assert history_resp.status_code == 200
    assert len(history_resp.json()) == 1

    register_resp = client.get("/api/register", headers=manager_headers)
    assert register_resp.status_code == 200
    entries = register_resp.json()
    assert any(e["event_kind"] == "break_glass_executed" for e in entries)

    verify_resp = client.get("/api/register/verify", headers=manager_headers)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True


def test_live_twilio_and_slack_mocked_dispatch_and_alert_storm_cooldown(client, manager_headers, monkeypatch):
    captured_posts: list[dict] = []

    class DummyResponse:
        def __init__(self, status_code: int):
            self.status_code = status_code

    def fake_post(url, **kwargs):
        if "11434" in url:
            raise httpx.ConnectError("mock ollama offline")
        captured_posts.append({"url": url, **kwargs})
        return DummyResponse(201 if "twilio.com" in url else 200)

    monkeypatch.setenv("ALERT_DRY_RUN", "false")
    monkeypatch.setenv("TWILIO_ACCOUNT_SID", "AC_test_sid")
    monkeypatch.setenv("TWILIO_AUTH_TOKEN", "super_secret_token_do_not_leak")
    monkeypatch.setenv("TWILIO_FROM_NUMBER", "+15005550006")
    monkeypatch.setenv("DEFAULT_INCIDENT_MANAGER_PHONE", "+15550001234")
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T00/B00/XXX")
    get_settings.cache_clear()
    monkeypatch.setattr(httpx, "post", fake_post)

    # Trigger P1 scenario on seeded payout-service (+1555... placeholder yields to DEFAULT_INCIDENT_MANAGER_PHONE)
    sim_resp = client.post("/api/simulate/run", headers=manager_headers, json={"scenario_key": "waf_payout_spike"})
    assert sim_resp.status_code == 201

    # Firing the same P1 scenario immediately within cooldown window must NOT place a duplicate Twilio call
    sim_dup = client.post("/api/simulate/run", headers=manager_headers, json={"scenario_key": "waf_payout_spike"})
    assert sim_dup.status_code == 201

    # Trigger P3 Slack digest -> should post to Slack webhook
    digest_resp = client.post("/api/actions/slack-digest", headers=manager_headers)
    assert digest_resp.status_code == 201

    alerts = client.get("/api/actions/alerts", headers=manager_headers).json()
    assert len(alerts) == 3
    twilio_alert = next(a for a in alerts if a["channel"] == "twilio_sms" and a["status"] == "sent")
    cooldown_alert = next(a for a in alerts if a["status"] == "suppressed_cooldown")
    slack_alert = next(a for a in alerts if a["channel"] == "slack_digest")
    assert twilio_alert["recipient"] == "+15550001234"
    assert cooldown_alert["dedup_key"] == twilio_alert["dedup_key"]
    assert "cooldown" in (cooldown_alert["provider_response"] or "").lower()
    assert slack_alert["status"] == "sent"
    # Never expose secret token in persisted alert audit fields
    assert "super_secret_token_do_not_leak" not in str(twilio_alert)
    # Only 1 Twilio HTTP POST + 1 Slack HTTP POST occurred despite 2 identical P1 WAF spikes
    assert len(captured_posts) == 2


def test_twilio_572006_auto_escalates_to_voice_and_supports_whatsapp(client, manager_headers, monkeypatch):
    calls: list[dict] = []

    class Resp:
        def __init__(self, status_code: int, text: str = ""):
            self.status_code = status_code
            self.text = text

    def fake_post(url, **kwargs):
        if "11434" in url:
            raise httpx.ConnectError("mock ollama offline")
        calls.append({"url": url, **kwargs})
        data = kwargs.get("data", {})
        if "Messages.json" in url and not str(data.get("From", "")).startswith("whatsapp:"):
            return Resp(400, '{"code":572006,"message":"Trial accounts can only use predefined SMS templates."}')
        if "Calls.json" in url and "Twiml" in data:
            return Resp(400, '{"code":0,"message":"Invalid or disallowed parameters provided - trial accounts have limited parameter access"}')
        return Resp(201, "{}")

    monkeypatch.setenv("ALERT_DRY_RUN", "false")
    monkeypatch.setenv("TWILIO_ALERT_CHANNEL", "auto")
    monkeypatch.setenv("TWILIO_ACCOUNT_SID", "AC_test_sid")
    monkeypatch.setenv("TWILIO_AUTH_TOKEN", "secret_token")
    monkeypatch.setenv("TWILIO_FROM_NUMBER", "+15005550006")
    monkeypatch.setenv("TWILIO_VOICE_URL", "https://handler.twilio.com/twiml/EHtest123")
    monkeypatch.setenv("DEFAULT_INCIDENT_MANAGER_PHONE", "+919640515494")
    get_settings.cache_clear()
    monkeypatch.setattr(httpx, "post", fake_post)

    sim_voice = client.post("/api/simulate/run", headers=manager_headers, json={"scenario_key": "root_login"})
    assert sim_voice.status_code == 201

    monkeypatch.setenv("TWILIO_ALERT_CHANNEL", "whatsapp")
    get_settings.cache_clear()
    sim_wa = client.post("/api/simulate/run", headers=manager_headers, json={"scenario_key": "waf_payout_spike"})
    assert sim_wa.status_code == 201

    deliveries = client.get("/api/actions/alerts", headers=manager_headers).json()
    assert any(d["channel"] == "twilio_voice" and d["status"] == "sent" for d in deliveries)
    assert any(d["channel"] == "twilio_whatsapp" and d["status"] == "sent" for d in deliveries)
    assert any(
        "Calls.json" in c["url"]
        and "https://handler.twilio.com/twiml/EHtest123?sev=P1" in c["data"].get("Url", "")
        for c in calls
    )
    assert any(c["data"].get("To") == "whatsapp:+919640515494" for c in calls)

