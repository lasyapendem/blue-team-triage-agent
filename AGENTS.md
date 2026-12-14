---
description: Project constitution, safety invariants, architecture pointers, and developer workflow for the Blue Team Security Triage Agent (Part 1 of 8).
---

# Blue Team Security Triage Agent — Project Constitution

> **Scope:** Part 1 of an 8-part Cloud Security & Compliance product suite. Built to work 100% locally at `$0` cost using authentic AWS Security Hub **ASFF** schemas and free-tier adapters (`Ollama`, `Twilio` trial, `Slack` webhook, `Bitbucket` webhook), with clean boundaries to plug in live AWS accounts (`GuardDuty`, `Inspector`, `EventBridge`, `Security Hub`, `SSM Automation`, `S3 Object Lock`).

---

## 1. Non-Negotiable Engineering & Security Invariants

1. **Deterministic Scoring Before LLM Reasoning:**
   - Severity scoring (`P1`, `P2`, `P3`), Context Store matching (`Known IPs`, `Bitbucket Deploy Windows`, `Asset Owners`), and Break-glass eligibility MUST be decided by deterministic Python rules (`docs/04-triage-scoring-rules.md`).
   - The LLM (`Ollama`, configurable via `OLLAMA_MODEL`) ONLY generates plain-English incident summaries and recommended actions from the verified enrichment packet. It MUST NEVER override severity downward, invent IP addresses/key IDs, or alter counts.
2. **Safe Break-Glass Guardrails:**
   - The 4 Break-glass playbooks (`waf_block_all`, `pause_payouts`, `disable_key`, `scale_to_0`) MUST default to `dry_run` / human-approved execution.
   - Real `boto3` AWS SSM execution requires BOTH `BREAK_GLASS_LIVE_ENABLED=true` AND an explicit human approval audit entry.
3. **Immutable Audit Trail (PCI DSS & Bank Evidence):**
   - Incident Register rows MUST be append-only with SHA-256 hash chaining locally, and support `S3 Object Lock (WORM)` export when AWS credentials are configured. Never edit or delete historical Incident Register entries.
4. **Zero Secrets or Raw PII in Prompts / Logs:**
   - Never log credentials, Twilio tokens, Slack webhook URLs, or cardholder data. Keep `.env` gitignored.
5. **Graceful Offline Degradation:**
   - If `Ollama`, `Twilio`, `Slack`, or `AWS` are offline or unconfigured, deterministic triage, Context Store matching, dry-run alerting/break-glass logs, and the Incident Register MUST continue working cleanly.
6. **Living Context Maintenance:**
   - Whenever you modify scoring rules, data schemas, or break-glass playbooks, update the corresponding file in `docs/` in the same change so project context never drifts back into tribal knowledge.

---

## 2. Context Map (Read On Demand — Do Not Guess)

Instead of putting everything in one giant `README.md`, domain context is split into focused modules:

- **Roadmap & 8-Part Fit:** [docs/00-roadmap-8-parts.md](./docs/00-roadmap-8-parts.md)
- **Market & Build-vs-Buy Rationale:** [docs/01-market-build-vs-buy.md](./docs/01-market-build-vs-buy.md)
- **System Architecture (Signals -> Detection -> Triage -> Actions):** [docs/02-architecture.md](./docs/02-architecture.md)
- **Data Contracts (ASFF, EventBridge, Bitbucket, Context Store):** [docs/03-data-contracts.md](./docs/03-data-contracts.md)
- **Deterministic P1 / P2 / P3 Scoring Matrix:** [docs/04-triage-scoring-rules.md](./docs/04-triage-scoring-rules.md)
- **Break-Glass SSM Playbooks & Safety Gates:** [docs/05-break-glass-runbooks.md](./docs/05-break-glass-runbooks.md)
- **$0 Local & Free-Tier Setup Guide:** [docs/06-free-local-setup.md](./docs/06-free-local-setup.md)
- **Phased Implementation Blueprint:** [docs/07-implementation-blueprint.md](./docs/07-implementation-blueprint.md)

### Agent Customizations (`.agents/`)
- **Workspace Rules:** `.agents/rules/` (`01-security-guardrails.md`, `02-asff-and-aws-adapters.md`, `03-context-maintenance.md`)
- **Reusable Skills:** `.agents/skills/` (`add-detection-rule`, `add-breakglass-ssm`)

---

## 3. Target Repository Layout (Implemented Phased After Phase 0 Review)

- `backend/` — FastAPI + Pydantic v2 + SQLAlchemy 2 (SQLite locally, DynamoDB/S3-ready adapters) + Pytest
- `frontend/` — React + TypeScript + Vite + Tailwind + Lucide + Vitest operational dashboard
- `docs/` — Modular living architecture, contracts, scoring specs, and runbooks
- `.agents/` — Progressive rules and operational skills for AI coding assistants

---

## 4. Standard Verification Commands (Once Implementation Begins)

- **Backend tests:** `.\backend\.venv\Scripts\python.exe -m pytest backend\tests -v`
- **Frontend tests & build:** `Set-Location frontend; npm test; npm run build`
