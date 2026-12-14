# Part 1 Phased Implementation Blueprint

This blueprint defines the exact incremental build plan for **Part 1 (Blue Team Security Triage Agent)** inside `blue-team-triage-agent/`.

---

## Tech Stack
- **Backend:** Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, SQLite (WAL mode), `httpx` (Twilio / Slack / Ollama), `pytest`
- **Local AI:** Ollama (`qwen2.5:7b` / `3b` configurable via `OLLAMA_MODEL`), with deterministic offline fallback
- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS, Lucide icons, Vitest

---

## Phased Build Plan

### Phase 1 — Foundation, Database & Ingestion Contracts
- Configure `backend/` (`pyproject.toml`, `requirements.txt`, `config.py`, SQLite + WAL `session.py`).
- Create ORM models: `SecurityFinding`, `KnownIp`, `DeployWindow`, `AssetOwner`, `TriageResult`, `AlertDelivery`, `BreakGlassAction`, `IncidentRegisterEntry`.
- Implement `/api/health`, `/api/context/*` (CRUD for Known IPs, Asset Owners, Deploy Windows), `/api/ingest/asff`, `/api/ingest/eventbridge`, `/api/webhooks/bitbucket`.
- Pytest verification of ASFF parsing, Bitbucket webhook deploy window creation, and Context Store CRUD.

### Phase 2 — Enrichment, Deterministic P1/P2/P3 Triage & WORM Incident Register
- Build Context Store enrichment engine (IP CIDR matching, active Bitbucket deploy window check, asset owner + PCI scope resolution).
- Build deterministic P1/P2/P3 scorer (`docs/04-triage-scoring-rules.md`).
- Build Ollama plain-English summarizer + deterministic fallback (`backend/app/services/triage/`).
- Build append-only SHA-256 hash-chained Incident Register (`backend/app/services/incident_register/`) + `S3WormStorageAdapter` stub/connector (`boto3` ready) + hash-chain integrity verifier endpoint.
- Pytest verification proving deploy-time IAM/key events downgrade to P3 while outside-pipeline untrusted events escalate to P1, and hash-chain integrity passes.

### Phase 3 — Alerting (Twilio / Slack), Break-Glass SSM & Local Blue Team Simulator
- Implement P1/P2 **Twilio** SMS/Voice client + **PagerDuty** adapter (`ALERT_DRY_RUN=true` safe default, live HTTP when configured).
- Implement P3 **Slack Incoming Webhook** daily digest formatter + preview/send endpoint.
- Implement the 4 **Break-glass SSM playbooks** (`waf_block_all`, `pause_payouts`, `disable_key`, `scale_to_0`) with mandatory approval gate & `BREAK_GLASS_LIVE_ENABLED=false` guard.
- Implement realistic Blue Team **Simulator** (`GuardDuty Fargate anomaly`, `Deploy key outside Bitbucket`, `Expected deploy IAM change`, `Root login`, `Inspector ECR CVE`, `WAF payout spike`).
- Pytest verification of dry-run alerting, Slack digest formatting, Break-glass approval rejection/execution, and simulator scenarios.

### Phase 4 — Operational Dashboard UI & End-to-End Verification
- Scaffold `frontend/` operational console:
  1. **Triage Queue & Live Signals** (P1/P2/P3 badges, Context enrichment chips, plain-English briefing)
  2. **Context Store** (Known IPs, Bitbucket Deploys, Asset Owners)
  3. **Alerting & Break-Glass Console** (Twilio/Slack delivery audit + guarded Break-glass approvals)
  4. **PCI Incident Register** (Hash-chain verification status + WORM evidence export)
  5. **Blue Team Simulator** (1-click scenario triggers)
- Vitest UI tests + Vite production build + complete Pytest verification.
