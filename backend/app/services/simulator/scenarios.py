"""Realistic local Blue Team simulator covering CloudTrail, GuardDuty, Inspector, WAF, and Bitbucket."""

from datetime import datetime, timezone
import uuid

from sqlalchemy.orm import Session

from app.models.finding import SecurityFinding
from app.schemas.context import BitbucketWebhookPayload
from app.schemas.ingestion import EventBridgeFindingInput
from app.services.alerting import dispatch_finding_alert
from app.services.context_store import record_bitbucket_webhook, seed_default_context
from app.services.ingestion import ingest_asff_payload, ingest_eventbridge_event
from app.services.triage import triage_finding
import json

SIMULATOR_SCENARIOS = [
    {
        "key": "deploy_key_outside_pipeline",
        "title": "1. Deploy Key Used Outside Bitbucket Pipeline (P1)",
        "detector": "EventBridge + CloudTrail",
        "description": "AKIA deploy credential calls ECS UpdateService from unknown IP 203.0.113.77 with no active pipeline.",
        "expected_severity": "P1",
    },
    {
        "key": "expected_deploy_iam_change",
        "title": "2. Expected IAM Change During Bitbucket Deploy (P3 Downgrade)",
        "detector": "Bitbucket Webhook + EventBridge",
        "description": "Triggers live Bitbucket IN_PROGRESS webhook from 34.199.54.11 then IAM change — enriched and downgraded to P3.",
        "expected_severity": "P3",
    },
    {
        "key": "guardduty_fargate_anomaly",
        "title": "3. GuardDuty ECS Fargate Runtime Anomaly (P1)",
        "detector": "GuardDuty (ASFF)",
        "description": "Authentic GuardDuty ASFF finding for suspicious runtime shell / crypto activity on PCI payout-service.",
        "expected_severity": "P1",
    },
    {
        "key": "root_login",
        "title": "4. AWS Root Account Sign-In (P1)",
        "detector": "EventBridge + CloudTrail",
        "description": "AWS Console root login from external IP — always triggers P1 immediate alert.",
        "expected_severity": "P1",
    },
    {
        "key": "waf_payout_spike",
        "title": "5. WAF / ALB Attack Spike on Payout API (P1)",
        "detector": "ALB + WAF + EventBridge",
        "description": "High-volume credential stuffing / abuse spike hitting PCI-scoped payout-service.",
        "expected_severity": "P1",
    },
    {
        "key": "inspector_ecr_cve",
        "title": "6. Inspector Critical CVE in ECR Image (P2)",
        "detector": "Inspector (ASFF)",
        "description": "Continuous ECR image scan flags CRITICAL OpenSSL CVE on payout-service container.",
        "expected_severity": "P2",
    },
]


def simulate_blue_team_scenario(db: Session, scenario_key: str) -> SecurityFinding:
    """Fire one realistic Blue Team signal, enrich/triage it, and dispatch P1/P2 alerts."""
    seed_default_context(db)
    now = datetime.now(timezone.utc)
    suffix = uuid.uuid4().hex[:6]

    if scenario_key == "deploy_key_outside_pipeline":
        finding = ingest_eventbridge_event(
            db,
            EventBridgeFindingInput(
                rule_name="deploy_key_outside_pipeline",
                source="aws.cloudtrail",
                timestamp=now,
                source_ip="203.0.113.77",
                actor="bitbucket-deploy-bot",
                access_key_id="AKIAIOSFODNN7EXAMPLE",
                resource_type="AwsIamAccessKey",
                resource_id="arn:aws:iam::123456789012:user/bitbucket-deploy-bot",
                service_name="payout-service",
                severity_label="HIGH",
                title="Deploy key AKIAIOSFODNN7EXAMPLE used outside Bitbucket pipeline",
                summary="Deploy key invoked ecs:UpdateService on payout-service from untrusted IP 203.0.113.77 outside CI/CD schedule.",
                is_simulated=True,
            ),
        )
    elif scenario_key == "expected_deploy_iam_change":
        record_bitbucket_webhook(
            db,
            BitbucketWebhookPayload(
                repository_slug="payout-service",
                service_name="payout-service",
                pipeline_uuid=f"{{sim-pipe-{suffix}}}",
                build_number=412,
                state="IN_PROGRESS",
                actor_name="lasya.dev",
                branch="main",
                runner_ip="34.199.54.11",
                started_at=now,
            ),
        )
        finding = ingest_eventbridge_event(
            db,
            EventBridgeFindingInput(
                rule_name="iam_change",
                source="aws.cloudtrail",
                timestamp=now,
                source_ip="34.199.54.11",
                actor="bitbucket-deploy-bot",
                resource_type="AwsIamRole",
                resource_id="arn:aws:iam::123456789012:role/payout-service-task-role",
                service_name="payout-service",
                severity_label="MEDIUM",
                title="IAM task role policy updated during Bitbucket build #412",
                summary="Task role updated by Bitbucket pipeline #412 from trusted runner IP 34.199.54.11.",
                is_simulated=True,
            ),
        )
    elif scenario_key == "guardduty_fargate_anomaly":
        finding = ingest_asff_payload(
            db,
            is_simulated=True,
            payload={
                "SchemaVersion": "2018-10-08",
                "Id": f"arn:aws:guardduty:us-east-1:123456789012:detector/sim/finding/{suffix}",
                "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/guardduty",
                "AwsAccountId": "123456789012",
                "Types": ["Execution:Runtime/ReverseShell"],
                "CreatedAt": now.isoformat(),
                "LastObservedAt": now.isoformat(),
                "Severity": {"Label": "CRITICAL", "Normalized": 95},
                "Title": "GuardDuty Runtime Monitoring: suspicious reverse shell inside Fargate payout-service",
                "Description": "ECS Fargate container running payout-service initiated outbound connection to untrusted IP 198.51.100.250.",
                "Resources": [
                    {
                        "Type": "AwsEcsContainer",
                        "Id": "arn:aws:ecs:us-east-1:123456789012:service/prod/payout-service",
                        "Region": "us-east-1",
                    }
                ],
                "ProductFields": {"source_ip": "198.51.100.250", "service_name": "payout-service"},
            },
        )[0]
    elif scenario_key == "root_login":
        finding = ingest_eventbridge_event(
            db,
            EventBridgeFindingInput(
                rule_name="root_login",
                source="aws.signin",
                timestamp=now,
                source_ip="192.0.2.88",
                actor="root",
                resource_type="AwsAccount",
                resource_id="arn:aws:iam::123456789012:root",
                severity_label="CRITICAL",
                title="AWS Root User Console Login Detected",
                summary="Root user logged into AWS Management Console from external IP 192.0.2.88 without break-glass ticket.",
                is_simulated=True,
            ),
        )
    elif scenario_key == "waf_payout_spike":
        finding = ingest_eventbridge_event(
            db,
            EventBridgeFindingInput(
                rule_name="waf_spike",
                source="aws.waf",
                timestamp=now,
                source_ip="203.0.113.199",
                resource_type="AwsWafWebAcl",
                resource_id="arn:aws:wafv2:us-east-1:123456789012:regional/webacl/checkout-alb-waf",
                service_name="payout-service",
                severity_label="HIGH",
                title="WAF Spike: 18,400 blocked payout abuse requests in 2 minutes",
                summary="ALB + WAF detected automated payout probing against payout-service from untrusted IP 203.0.113.199.",
                is_simulated=True,
            ),
        )
    elif scenario_key == "inspector_ecr_cve":
        finding = ingest_asff_payload(
            db,
            is_simulated=True,
            payload={
                "SchemaVersion": "2018-10-08",
                "Id": f"arn:aws:inspector2:us-east-1:123456789012:finding/cve-{suffix}",
                "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/inspector",
                "AwsAccountId": "123456789012",
                "Types": ["Software and Configuration Checks/Vulnerabilities/CVE"],
                "CreatedAt": now.isoformat(),
                "LastObservedAt": now.isoformat(),
                "Severity": {"Label": "CRITICAL", "Normalized": 88},
                "Title": "CVE-2026-4410 Critical OpenSSL vulnerability in payout-service ECR image",
                "Description": "Inspector continuous scan found exploitable OpenSSL CVE in ECR image prod/payout-service:latest.",
                "Resources": [
                    {
                        "Type": "AwsEcrContainerImage",
                        "Id": "arn:aws:ecr:us-east-1:123456789012:repository/payout-service",
                        "Region": "us-east-1",
                    }
                ],
                "ProductFields": {"service_name": "payout-service"},
            },
        )[0]
    else:
        raise ValueError(f"Unknown simulator scenario '{scenario_key}'.")

    triage = triage_finding(db, finding_uid=finding.finding_uid)
    dispatch_finding_alert(
        db,
        finding=finding,
        triage=triage,
        enrichment_dict=json.loads(triage.enrichment_json),
    )
    db.refresh(finding)
    return finding
