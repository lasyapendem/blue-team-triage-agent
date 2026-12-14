---
description: Core security guardrails enforcing deterministic P1/P2/P3 scoring, safe Break-glass gating, immutable Incident Register writes, and secret hygiene.
---

# Security & Reliability Guardrails

1. **Never let an LLM assign or override severity scores (`P1`, `P2`, `P3`).**
   - Severity and Break-glass eligibility must always come from deterministic Python logic matching `docs/04-triage-scoring-rules.md`.
2. **Default to Dry-Run for External Side Effects.**
   - `ALERT_DRY_RUN` defaults to `true` and `BREAK_GLASS_LIVE_ENABLED` defaults to `false`.
   - Break-glass actions (`waf_block_all`, `pause_payouts`, `disable_key`, `scale_to_0`) must enforce explicit human approval records and write to the Incident Register.
3. **Append-Only Incident Register.**
   - Never implement `PUT`, `PATCH`, or `DELETE` endpoints on the Incident Register. Preserve SHA-256 hash chaining (`prev_hash` -> `record_hash`).
4. **No Secrets in Code, Logs, or Prompts.**
   - Never print or persist `TWILIO_AUTH_TOKEN`, `SLACK_WEBHOOK_URL`, `BITBUCKET_WEBHOOK_SECRET`, or AWS credentials.
