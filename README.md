# Blue Team Security Triage Agent (Part 1 of 8)

An event-driven **Blue Team Security Triage & Compliance Agent** built to ingest AWS Security Hub **ASFF** findings and custom EventBridge security signals, enrich them against a live **Context Store** (Known IPs, Bitbucket Deploys, Asset Owners), score **P1 / P2 / P3** deterministically, generate plain-English briefings via local **Ollama**, route alerts to **Twilio / PagerDuty** (P1/P2) and **Slack** (P3 digest), guard **Break-glass SSM Automation** playbooks, and record tamper-evident **WORM** audit logs for PCI DSS and partner bank reviews.

> **Why Context Lives Outside This README:**  
> Rather than stuffing every architectural decision into one long README, project knowledge is organized modularly for both engineers and AI coding agents.

## Where Everything Lives

- **AI & Developer Constitution:** [AGENTS.md](./AGENTS.md)
- **8-Part Product Fit:** [docs/00-roadmap-8-parts.md](./docs/00-roadmap-8-parts.md)
- **Market & Build-vs-Buy Analysis:** [docs/01-market-build-vs-buy.md](./docs/01-market-build-vs-buy.md)
- **System Architecture:** [docs/02-architecture.md](./docs/02-architecture.md)
- **Data Contracts (ASFF, Bitbucket, Context Store):** [docs/03-data-contracts.md](./docs/03-data-contracts.md)
- **Deterministic P1 / P2 / P3 Scoring Matrix:** [docs/04-triage-scoring-rules.md](./docs/04-triage-scoring-rules.md)
- **Break-Glass SSM Playbooks:** [docs/05-break-glass-runbooks.md](./docs/05-break-glass-runbooks.md)
- **$0 Free-Tier Setup Guide:** [docs/06-free-local-setup.md](./docs/06-free-local-setup.md)
- **Phased Implementation Blueprint:** [docs/07-implementation-blueprint.md](./docs/07-implementation-blueprint.md)
- **Agent Rules & Skills:** [.agents/rules/](./.agents/rules) and [.agents/skills/](./.agents/skills)

## Quick Start (Windows PowerShell)

### 1. Start the Backend (FastAPI on port `8010`)
```powershell
cd C:\Users\lasya\OneDrive\Desktop\blue-team-triage-agent\backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8010 --reload
```

### 2. Start the Frontend Console (Vite on port `5174`)
```powershell
cd C:\Users\lasya\OneDrive\Desktop\blue-team-triage-agent\frontend
npm run dev
```
Open `http://127.0.0.1:5174` in your browser.

### 3. Run the Full Production Stack in Docker (PostgreSQL + Backend + Nginx SSE)
```powershell
cd C:\Users\lasya\OneDrive\Desktop\blue-team-triage-agent
docker compose up --build
```
Open `http://localhost:5174` (automatically runs Alembic migrations on PostgreSQL and proxies `/api/events/stream` cleanly).

### 4. Run Automated Tests
```powershell
# Backend tests (all phases + Alembic)
C:\Users\lasya\OneDrive\Desktop\blue-team-triage-agent\backend\.venv\Scripts\python.exe -m pytest C:\Users\lasya\OneDrive\Desktop\blue-team-triage-agent\backend\tests -v

# Frontend tests & production build
cd C:\Users\lasya\OneDrive\Desktop\blue-team-triage-agent\frontend
npm test
npm run build
```
