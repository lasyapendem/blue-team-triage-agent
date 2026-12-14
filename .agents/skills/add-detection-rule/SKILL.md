---
name: add-detection-rule
description: Use this skill when adding a new EventBridge security rule, GuardDuty/Inspector ASFF pattern, or modifying P1/P2/P3 triage scoring behavior.
---

# Add Detection or Triage Rule

Follow these steps whenever introducing a new Blue Team signal or severity rule:

1. **Check Existing Spec First:**
   Read [docs/04-triage-scoring-rules.md](../../../docs/04-triage-scoring-rules.md) and [docs/03-data-contracts.md](../../../docs/03-data-contracts.md) to ensure the rule fits existing `P1`, `P2`, or `P3` semantics.
2. **Define Context Dependencies:**
   Specify explicitly whether the rule depends on `known_ips`, `deploy_windows` (Bitbucket), or `asset_owners.is_pci_scope`.
3. **Implement Deterministically:**
   Add pure Python classification/scoring logic before any LLM prompt call; provide a clear deterministic explanation string.
4. **Add Simulator Payload:**
   Include a realistic sample ASFF or EventBridge payload in the simulator so the rule can be demonstrated locally without an AWS account.
5. **Test & Sync Docs:**
   - Add a Pytest covering both true-positive (e.g., untrusted IP outside deploy -> `P1`) and context-downgraded (e.g., active Bitbucket deploy + trusted IP -> `P3`) cases.
   - Update `docs/04-triage-scoring-rules.md` with the new rule row.
