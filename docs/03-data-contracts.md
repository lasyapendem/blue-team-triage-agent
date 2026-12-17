# Data Contracts & Schemas

## 1. AWS Security Finding Format (ASFF Input Contract)
Endpoint: `POST /api/ingest/asff` (Optional `?async_mode=true` returns `202 Accepted` and processes in background worker; Auth: `X-API-Key`, `X-Hub-Signature-256` HMAC-SHA256, or `Incident Manager` Bearer JWT)

Minimum fields consumed from AWS Security Hub ASFF findings:
```json
{
  "SchemaVersion": "2018-10-08",
  "Id": "arn:aws:guardduty:us-east-1:123456789012:detector/abc/finding/001",
  "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/guardduty",
  "GeneratorId": "guardduty-detector",
  "AwsAccountId": "123456789012",
  "Types": ["TTPs/UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS"],
  "CreatedAt": "2026-12-10T08:00:00Z",
  "Severity": {
    "Label": "HIGH",
    "Normalized": 80,
    "Original": "8.0"
  },
  "Title": "IAM deploy key used outside expected CI/CD environment",
  "Description": "Access key AKIAEXAMPLE invoked ECS/IAM APIs from 198.51.100.50.",
  "Resources": [
    {
      "Type": "AwsIamAccessKey",
      "Id": "arn:aws:iam::123456789012:user/bitbucket-deploy",
      "Details": {
        "AwsIamAccessKey": {
          "UserName": "bitbucket-deploy",
          "AccessKeyId": "AKIAIOSFODNN7EXAMPLE"
        }
      }
    }
  ],
  "ProductFields": {
    "aws/securityhub/FindingId": "...",
    "source_ip": "198.51.100.50"
  }
}
```
> **Note:** Our normalizer extracts `source_ip`, `actor`, `access_key_id`, `resource_id`, `resource_type`, `finding_type`, and `severity_label` gracefully even when optional nested ASFF keys are omitted.

---

## 2. Custom EventBridge Security Rule Contract
Endpoint: `POST /api/ingest/eventbridge` (Optional `?async_mode=true` returns `202 Accepted` and processes in background worker; Auth: `X-API-Key`, `X-Hub-Signature-256` HMAC-SHA256, or `Incident Manager` Bearer JWT)

Normalized schema for custom EventBridge rules (`deploy_key_outside_pipeline`, `root_login`, `iam_change`, `waf_spike`, `app_log_anomaly`):
```json
{
  "rule_name": "deploy_key_outside_pipeline",
  "source": "aws.cloudtrail",
  "detail_type": "AWS API Call via CloudTrail",
  "account_id": "123456789012",
  "region": "us-east-1",
  "timestamp": "2026-12-10T08:05:00Z",
  "source_ip": "203.0.113.77",
  "actor": "bitbucket-deploy-bot",
  "access_key_id": "AKIAIOSFODNN7EXAMPLE",
  "resource_id": "arn:aws:ecs:us-east-1:123456789012:service/payouts-prod/payout-worker",
  "summary": "Deploy key invoked UpdateService outside Bitbucket pipeline IP range.",
  "raw_event": {}
}
```

---

## 3. Bitbucket Pipeline Webhook Contract
Endpoint: `POST /api/webhooks/bitbucket` (Auth: `X-Hub-Signature-256` / `X-Hub-Signature` HMAC-SHA256, `X-Webhook-Secret`, or `Incident Manager` Bearer JWT)

```json
{
  "repository_slug": "payout-service",
  "pipeline_uuid": "{pipe-412}",
  "build_number": 412,
  "state": "IN_PROGRESS",
  "actor_name": "lasya.dev",
  "branch": "main",
  "runner_ip": "34.199.54.11",
  "started_at": "2026-12-10T08:00:00Z",
  "ended_at": null
}
```
States handled: `IN_PROGRESS` (opens active deploy window), `SUCCESSFUL` / `FAILED` / `STOPPED` (closes deploy window with short 5-minute grace buffer for post-deploy health checks).

---

## 4. Context Store Tables
- **`known_ips`**: `id`, `cidr_or_ip`, `label`, `category` (`office_vpn | bitbucket_runner | partner_bank | waf_allowlist`), `trusted` (bool), `notes`.
- **`deploy_windows`**: `id`, `repository_slug`, `service_name`, `pipeline_uuid`, `build_number`, `state`, `actor_name`, `runner_ip`, `started_at`, `ended_at`.
- **`asset_owners`**: `id`, `resource_pattern`, `service_name`, `owner_team`, `owner_name`, `oncall_phone`, `slack_channel`, `is_pci_scope` (bool).

---

## 5. Immutable Incident Register Entry
Every triaged finding appends one immutable row:
- `incident_uid` (e.g., `BT-INC-20261210-001`)
- `finding_id`, `source_detector` (`guardduty | inspector | eventbridge | security_hub`)
- `severity_score` (`P1 | P2 | P3`)
- `enrichment_json` (`known_ip_match`, `active_deploy_match`, `asset_owner`, `is_pci_scope`)
- `plain_english_summary`
- `recommended_break_glass` (nullable playbook name)
- `prev_hash`, `record_hash` (SHA-256 over canonical fields + `prev_hash`)
- `worm_exported` (bool), `worm_uri` (local path or `s3://...`)

---

## 6. Real-Time SSE Event Stream (`GET /api/events/stream`)
Authenticated SSE stream (`Authorization: Bearer <token>`, `text/event-stream`) publishing:
- `connected` (stream opened + subscriber count)
- `finding_created` (async ingestion `202` queued finding)
- `finding_triaged` (P1/P2/P3 scoring + AI briefing + WORM seal completed)
- `alert_dispatched` (Twilio / PagerDuty / cooldown suppression / Slack digest recorded)
- `break_glass_executed` (SSM playbook dry-run/live execution recorded)
- `deploy_window_updated` (Bitbucket deploy window opened/closed)
