---
name: add-breakglass-ssm
description: Use this skill when adding, modifying, or testing any SSM Automation Break-glass containment playbook (such as WAF blocking, payout pauses, key disabling, or ECS scaling).
---

# Add or Modify Break-Glass SSM Playbook

Break-glass actions impact live availability or payments. Always follow this checklist:

1. **Document Rollback First:**
   Add the exact AWS API/SSM action, dry-run simulation behavior, and manual rollback command to [docs/05-break-glass-runbooks.md](../../../docs/05-break-glass-runbooks.md).
2. **Enforce Safety Gates:**
   - Default to `dry_run` unless `BREAK_GLASS_LIVE_ENABLED=true`.
   - Require explicit human approval metadata (`approved_by`, `approval_reason`) before execution.
3. **Write Immutable Audit Proof:**
   Ensure both dry-run and live executions append a signed/hashed record into the Incident Register.
4. **Verify With Tests:**
   Add Pytest checks verifying:
   - Unapproved requests are rejected (`400` / `403`).
   - Approved requests default to `dry_run` when `BREAK_GLASS_LIVE_ENABLED=false`.
   - Audit record is appended to the Incident Register without mutating earlier entries.
