# Break-Glass SSM Automation Playbooks & Safety Gates

## Safety Policy
Break-glass actions immediately halt traffic, payouts, credentials, or running containers. Because an accidental trigger causes customer downtime:
1. **`BREAK_GLASS_LIVE_ENABLED` defaults to `false`.** Local runs execute safe `dry_run` simulations and record exact AWS SSM payloads without touching AWS.
2. **RBAC + Human Approval Gate:** Only an authenticated **Incident Manager** (`Bearer JWT`, verified role) can trigger Break-glass playbooks; `Viewer` accounts receive `403 Forbidden`. The backend stamps `approved_by` directly from the verified JWT session identity (never trusting client form overrides) alongside a mandatory `approval_reason`, and logs permanently into the Incident Register.
3. **Never Bypass Rollback Documentation:** Each playbook defines its exact AWS API/SSM action and exact rollback procedure.

---

## The 4 Supported Playbooks

| Playbook ID | Trigger Example | AWS SSM / API Action (Live Mode) | Dry-Run Output | Rollback Procedure |
| --- | --- | --- | --- | --- |
| **`waf_block_all`** | Sustained WAF/ALB exploit flood against payment/checkout ALB | Attach emergency AWS WAF IP-block / lock rule to target WebACL | Simulates rule swap & logs WebACL target + blocked CIDR/rule | Remove emergency block rule or revert WebACL priority |
| **`pause_payouts`** | Suspected payment abuse, anomalous payout spike, or compromised payout worker | Set `/prod/payouts/enabled = "false"` in AWS SSM Parameter Store | Simulates parameter flip & logs previous vs new value | Restore `/prod/payouts/enabled = "true"` after Incident Manager sign-off |
| **`disable_key`** | `deploy_key_outside_pipeline` or GuardDuty key exfiltration | `iam:UpdateAccessKey(UserName=..., AccessKeyId=..., Status="Inactive")` | Simulates key deactivation & logs `AccessKeyId` | Rotate new key via Secrets Manager/Bitbucket; delete compromised key |
| **`scale_to_0`** | GuardDuty ECS Fargate runtime compromise on container | `ecs:UpdateService(cluster=..., service=..., desiredCount=0)` | Simulates ECS scale-down & records previous `desiredCount` | Deploy patched ECR image and restore `desiredCount` |
