import type { SecurityFinding } from "../types/api";

export interface WhatIfEvaluation {
  severity: "P1" | "P2" | "P3";
  matchedRule: string;
  channel: "phone_page" | "slack_digest";
  breakGlass: string | null;
  explanation: string;
}

/**
 * Mirrors backend deterministic scoring rules (docs/04-triage-scoring-rules.md)
 * purely for live UI "What-If Context" sandbox previews without altering stored data.
 */
export function evaluateWhatIfContext(
  finding: SecurityFinding,
  deployActive: boolean,
  trustedIp: boolean,
): WhatIfEvaluation {
  const rule = finding.rule_or_type.toLowerCase();
  const text = `${finding.title} ${finding.description}`.toLowerCase();
  const sev = finding.raw_severity_label.toUpperCase();
  const isPci = finding.triage_result?.is_pci_scope ?? false;

  if (rule.includes("root_login") || text.includes("root user") || text.includes("root login")) {
    return {
      severity: "P1",
      matchedRule: "root_login",
      channel: "phone_page",
      breakGlass: finding.access_key_id ? "disable_key" : null,
      explanation: "Root console login always stays P1 even during active deploys or office IPs.",
    };
  }

  const isDeployOrIam = ["deploy_key", "deploy key", "iam_change", "iam policy", "iam user", "updateservice"].some(
    (tok) => rule.includes(tok) || text.includes(tok),
  );

  if (isDeployOrIam && deployActive && trustedIp) {
    return {
      severity: "P3",
      matchedRule: "expected_deploy_activity",
      channel: "slack_digest",
      breakGlass: null,
      explanation: "Matched active Bitbucket deploy from a trusted IP — safely calmed down to P3 daily digest.",
    };
  }

  if (
    (rule.includes("deploy_key") ||
      rule.includes("credentialexfiltration") ||
      ((finding.actor ?? "").toLowerCase().includes("deploy") && finding.access_key_id !== null)) &&
    (!deployActive || !trustedIp)
  ) {
    return {
      severity: "P1",
      matchedRule: "deploy_key_outside_pipeline",
      channel: "phone_page",
      breakGlass: "disable_key",
      explanation: "Deploy key ran without matching BOTH an active pipeline and a trusted IP — escalates to P1.",
    };
  }

  if ((rule.includes("iam_change") || rule.includes("iam")) && (!deployActive || !trustedIp)) {
    return {
      severity: "P1",
      matchedRule: "unapproved_iam_change",
      channel: "phone_page",
      breakGlass: "disable_key",
      explanation: "IAM modification lacks an active deploy from a trusted runner IP — escalates to P1.",
    };
  }

  if (finding.source_detector === "guardduty" && (sev === "CRITICAL" || (sev === "HIGH" && (!trustedIp || isPci)))) {
    return {
      severity: "P1",
      matchedRule: "guardduty_runtime_critical",
      channel: "phone_page",
      breakGlass: finding.resource_type === "AwsIamAccessKey" ? "disable_key" : "scale_to_0",
      explanation: "GuardDuty high/critical runtime threat never auto-downgrades on deploy windows.",
    };
  }

  if ((rule.includes("waf_spike") || rule.includes("waf") || text.includes("flood")) && isPci && !trustedIp) {
    return {
      severity: "P1",
      matchedRule: "waf_attack_payouts",
      channel: "phone_page",
      breakGlass: (finding.service_name ?? "").includes("payout") || text.includes("payout") ? "pause_payouts" : "waf_block_all",
      explanation: "Untrusted traffic spike against PCI payment service escalates to P1 emergency response.",
    };
  }

  if (finding.source_detector === "inspector" && (sev === "CRITICAL" || sev === "HIGH")) {
    return {
      severity: "P2",
      matchedRule: "inspector_critical_cve",
      channel: "phone_page",
      breakGlass: null,
      explanation: "Container CVE severity remains P2 for same-day patch scheduling.",
    };
  }

  return {
    severity: finding.triage_result?.severity_score ?? "P3",
    matchedRule: finding.triage_result?.matched_rule ?? "low_severity_or_informational",
    channel: finding.triage_result?.recommended_channel === "phone_page" ? "phone_page" : "slack_digest",
    breakGlass: finding.triage_result?.recommended_break_glass ?? null,
    explanation: "Standard rule applies based on detector telemetry and asset scope.",
  };
}

export function getHumanHeadline(finding: SecurityFinding): string {
  const rule = finding.triage_result?.matched_rule ?? finding.rule_or_type;
  switch (rule) {
    case "expected_deploy_activity":
      return "Scheduled deployment activity confirmed safe — nobody was paged.";
    case "deploy_key_outside_pipeline":
      return "A deployment key was used outside normal release hours from an unfamiliar location.";
    case "unapproved_iam_change":
      return "Cloud permissions were changed without a matching Bitbucket deployment.";
    case "root_login":
      return "The master AWS Root account signed in from an external IP address.";
    case "guardduty_runtime_critical":
      return "Suspicious runtime shell activity was spotted inside a payment server container.";
    case "waf_attack_payouts":
      return "An unusually large wave of automated abuse requests is hitting the payment gateway.";
    case "inspector_critical_cve":
      return "A critical software vulnerability was found inside a production container image.";
    default:
      return finding.title;
  }
}

export function getDetectorFriendlyName(detector: string): string {
  const map: Record<string, string> = {
    guardduty: "GuardDuty Runtime Monitor",
    inspector: "Inspector CVE Scanner",
    eventbridge: "CloudTrail / EventBridge",
    security_hub: "Security Hub",
    waf: "ALB + WAF Firewall",
  };
  return map[detector.toLowerCase()] ?? detector;
}
