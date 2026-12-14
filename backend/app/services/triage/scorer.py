"""Deterministic P1 / P2 / P3 triage scoring rules matching docs/04-triage-scoring-rules.md."""

from dataclasses import dataclass

from app.models.finding import SecurityFinding
from app.services.context_store import EnrichmentContext


@dataclass(frozen=True)
class TriageDecision:
    severity_score: str  # P1 | P2 | P3
    matched_rule: str
    scoring_reason: str
    recommended_channel: str  # phone_page | slack_digest
    recommended_break_glass: str | None


def score_finding(finding: SecurityFinding, ctx: EnrichmentContext) -> TriageDecision:
    """Apply deterministic Blue Team scoring rules using finding telemetry and Context Store."""
    rule_lower = finding.rule_or_type.lower()
    title_desc = f"{finding.title} {finding.description}".lower()
    sev = finding.raw_severity_label.upper()

    # P1 Rule 1: Root account login (always critical)
    if "root_login" in rule_lower or "root user" in title_desc or "root login" in title_desc:
        return TriageDecision(
            severity_score="P1",
            matched_rule="root_login",
            scoring_reason="AWS root account sign-in detected; root access is always classified P1.",
            recommended_channel="phone_page",
            recommended_break_glass="disable_key" if finding.access_key_id else None,
        )

    # Check expected CI/CD deploy downgrade for deploy key / IAM activity
    is_deploy_or_iam = any(
        tok in rule_lower or tok in title_desc
        for tok in ("deploy_key", "deploy key", "iam_change", "iam policy", "iam user", "updateservice")
    )
    if is_deploy_or_iam and ctx.deploy_status == "active_deploy" and ctx.ip_status == "trusted_known_ip":
        return TriageDecision(
            severity_score="P3",
            matched_rule="expected_deploy_activity",
            scoring_reason=(
                f"Activity matched active Bitbucket deploy ({ctx.deploy_detail.get('repository_slug')}) "
                f"from trusted IP ({ctx.matched_ip_label}); downgraded to P3."
            ),
            recommended_channel="slack_digest",
            recommended_break_glass=None,
        )

    # P1 Rule 2: Deploy key or credential exfiltration outside active pipeline / untrusted IP
    if (
        "deploy_key" in rule_lower
        or "credentialexfiltration" in rule_lower
        or ("deploy" in (finding.actor or "").lower() and finding.access_key_id is not None)
    ) and (ctx.deploy_status == "no_active_deploy" or ctx.ip_status == "untrusted_ip"):
        return TriageDecision(
            severity_score="P1",
            matched_rule="deploy_key_outside_pipeline",
            scoring_reason=(
                f"Deploy credential used with deploy_status={ctx.deploy_status} and ip_status={ctx.ip_status}."
            ),
            recommended_channel="phone_page",
            recommended_break_glass="disable_key",
        )

    # P1 Rule 3: Unapproved IAM change
    if ("iam_change" in rule_lower or "iam" in rule_lower) and (
        ctx.deploy_status == "no_active_deploy" or ctx.ip_status == "untrusted_ip"
    ):
        return TriageDecision(
            severity_score="P1",
            matched_rule="unapproved_iam_change",
            scoring_reason=(
                f"IAM modification detected outside approved deploy ({ctx.deploy_status}, {ctx.ip_status})."
            ),
            recommended_channel="phone_page",
            recommended_break_glass="disable_key",
        )

    # P1 Rule 4: GuardDuty runtime or high/critical anomaly
    if finding.source_detector == "guardduty" and (
        sev == "CRITICAL" or (sev == "HIGH" and (ctx.ip_status == "untrusted_ip" or ctx.is_pci_scope))
    ):
        bg = "disable_key" if finding.resource_type == "AwsIamAccessKey" else "scale_to_0"
        return TriageDecision(
            severity_score="P1",
            matched_rule="guardduty_runtime_critical",
            scoring_reason=(
                f"GuardDuty {sev} finding on {'PCI-scoped ' if ctx.is_pci_scope else ''}resource "
                f"with ip_status={ctx.ip_status}."
            ),
            recommended_channel="phone_page",
            recommended_break_glass=bg,
        )

    # P1 Rule 5: WAF / ALB attack targeting PCI / payouts
    if ("waf_spike" in rule_lower or "waf" in rule_lower or "flood" in title_desc) and ctx.is_pci_scope and (
        ctx.ip_status != "trusted_known_ip"
    ):
        bg = "pause_payouts" if "payout" in title_desc or "payout" in (finding.service_name or "").lower() else "waf_block_all"
        return TriageDecision(
            severity_score="P1",
            matched_rule="waf_attack_payouts",
            scoring_reason="WAF/ALB attack spike targeting PCI-scoped payment/checkout service from untrusted IP.",
            recommended_channel="phone_page",
            recommended_break_glass=bg,
        )

    # P2 Rule 1: Inspector Critical/High CVE
    if finding.source_detector == "inspector" and sev in {"CRITICAL", "HIGH"}:
        return TriageDecision(
            severity_score="P2",
            matched_rule="inspector_critical_cve",
            scoring_reason=f"Inspector reported {sev} CVE vulnerability on ECR/container workload.",
            recommended_channel="phone_page",
            recommended_break_glass=None,
        )

    # P2 Rule 2: Non-PCI WAF spike
    if "waf" in rule_lower or "waf spike" in title_desc:
        return TriageDecision(
            severity_score="P2",
            matched_rule="waf_spike_non_pci",
            scoring_reason="WAF/ALB anomaly spike detected on non-PCI workload.",
            recommended_channel="phone_page",
            recommended_break_glass=None,
        )

    # P2 Rule 3: GuardDuty medium from untrusted IP
    if finding.source_detector == "guardduty" and sev == "MEDIUM" and ctx.ip_status == "untrusted_ip":
        return TriageDecision(
            severity_score="P2",
            matched_rule="guardduty_medium_untrusted",
            scoring_reason="GuardDuty MEDIUM anomaly originating from untrusted IP.",
            recommended_channel="phone_page",
            recommended_break_glass=None,
        )

    # P2 Rule 4: Security Hub PCI DSS high/critical failure
    if finding.source_detector == "security_hub" and sev in {"CRITICAL", "HIGH"}:
        return TriageDecision(
            severity_score="P2",
            matched_rule="security_hub_pci_failed",
            scoring_reason=f"Security Hub reported {sev} control failure.",
            recommended_channel="phone_page",
            recommended_break_glass=None,
        )

    # Default P3: Low/Medium non-critical -> Daily Slack Digest
    return TriageDecision(
        severity_score="P3",
        matched_rule="low_severity_or_informational",
        scoring_reason="Low-severity or non-urgent finding routed to daily digest.",
        recommended_channel="slack_digest",
        recommended_break_glass=None,
    )
