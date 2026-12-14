# Deterministic Triage Scoring Rules (P1 / P2 / P3)

> **Invariant:** Severity scores are **100% deterministic in Python**. The LLM explains the score in plain English—it never invents or downgrades a P1/P2/P3 score.

---

## 1. Context Enrichment Steps (Run Before Scoring)

For every incoming finding or EventBridge event, Python resolves:
1. **`ip_status`**: Is `source_ip` inside any trusted CIDR in `known_ips`? (`trusted_known_ip` | `untrusted_ip` | `no_ip_present`)
2. **`deploy_status`**: Is there an active (or <5 min recently finished) `IN_PROGRESS` Bitbucket deploy window matching the affected service/repo? (`active_deploy` | `no_active_deploy`)
3. **`asset_context`**: Matching `asset_owners` entry (`owner_team`, `oncall_phone`, `slack_channel`, `is_pci_scope`).

---

## 2. Deterministic Scoring Matrix

### **P1 — Critical (Immediate Phone Page + Break-Glass Candidate)**
Triggered if ANY of the following holds:
1. **`root_login`:** AWS root user console or API sign-in detected (always P1, regardless of IP or deploy).
2. **`deploy_key_outside_pipeline`:** Deploy key/credential used AND (`deploy_status == no_active_deploy` OR `ip_status == untrusted_ip`).
   - *Break-glass recommendation:* `disable_key`
3. **`unapproved_iam_change`:** IAM policy/role/key creation or privilege escalation outside an `active_deploy` or from an `untrusted_ip`.
   - *Break-glass recommendation:* `disable_key`
4. **`guardduty_runtime_critical`:** GuardDuty ECS Fargate runtime anomaly / credential exfiltration / crypto mining (`Severity.Label == CRITICAL` or `HIGH` from untrusted IP or on `is_pci_scope == true`).
   - *Break-glass recommendation:* `scale_to_0` (for compromised container) or `disable_key` (for exfiltrated key)
5. **`waf_attack_payouts`:** Sustained ALB/WAF flood or exploit spike targeting a PCI/payout endpoint (`is_pci_scope == true`) from untrusted IPs.
   - *Break-glass recommendation:* `waf_block_all` or `pause_payouts`

### **P2 — High (Urgent Phone/SMS Alert — Investigation Required)**
Triggered if not P1 and ANY of the following holds:
1. **`inspector_critical_cve`:** Inspector detects a `CRITICAL` or exploitable `HIGH` CVE on an ECR image used by an internet-facing or `is_pci_scope == true` service.
2. **`waf_spike_non_pci`:** Significant WAF/ALB block spike on a non-PCI asset.
3. **`guardduty_medium_untrusted`:** GuardDuty `MEDIUM` anomaly from an `untrusted_ip` with `no_active_deploy`.
4. **`security_hub_pci_failed`:** Security Hub PCI DSS control flips from `PASSED` to `FAILED` on a production resource.

### **P3 — Low / Expected Operational Activity (Daily Slack/Email Digest)**
Triggered when:
1. **Expected Deploy Activity:** `iam_change` or `deploy_key` activity occurs **during** `active_deploy` **AND** originates from a `trusted_known_ip` (`bitbucket_runner` / `office_vpn`). *(Downgraded safely with full audit reason!)*
2. **Low/Medium Non-Critical CVEs:** Inspector `LOW` or `MEDIUM` CVE on non-PCI/internal image.
3. **Informational / Low Severity:** Security Hub `LOW` / `INFORMATIONAL` posture findings without untrusted external access.

---

## 3. Routing Output by Score

| Score | Alert Channel | Break-Glass Eligibility | Incident Register |
| --- | --- | --- | --- |
| **P1** | Immediate Phone / SMS (`Twilio` / `PagerDuty`) | Eligible (human approval required unless armed) | Logged immediately (WORM) |
| **P2** | Urgent SMS / Incident Manager (`Twilio` / `PagerDuty`) | Manual review only | Logged immediately (WORM) |
| **P3** | Batched into **Slack / Email Daily Digest** | None | Logged immediately (WORM) |
