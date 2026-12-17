# $0 Free-Tier Local Setup & Future AWS Wiring Guide

This project runs **100% free locally on Windows 11** without needing a paid OpenAI key or an enterprise AWS account upfront.

---

## 1. Free-Tier Stack Map

| Component | Free Local Choice | Cost | Notes |
| --- | --- | --- | --- |
| **LLM Summarizer** | **Ollama (`qwen2.5:7b` or `qwen2.5:3b`)** | **$0** | Offline fallback summary runs automatically if Ollama is stopped. |
| **Database** | **SQLite** locally OR **PostgreSQL 16 + Alembic** (Docker) | **$0** | Stores findings, Context Store, and hash-chained Incident Register safely across upgrades. |
| **RAG Incident Memory** | **ChromaDB + `all-MiniLM-L6-v2`** | **$0** | Local semantic search over historical Blue Team runbooks & past resolved incidents. |
| **Audit Reports** | **ReportLab PDF + Markdown** | **$0** | Export single forensic finding reports & full PCI WORM ledger PDFs without external tools. |
| **Container Runtime** | **Docker Compose** (`postgres` + `backend` + `frontend` Nginx) | **$0** | Reaches host Ollama at `host.docker.internal:11434` and keeps `/api/events/stream` SSE unbuffered. |
| **P1 / P2 Phone Page** | **Twilio Free Trial** *(optional)* | **$0** | Can call/text your verified phone number using free trial credits; leave `ALERT_DRY_RUN=true` until keys are added. |
| **P3 Daily Digest** | **Slack Free Plan Incoming Webhook** *(optional)* | **$0** | Free Slack workspace allows up to 10 incoming webhooks; dry-run logs payloads locally when unset. |
| **CI/CD Deploy Feed** | **Bitbucket Cloud Free Plan Webhook** *(optional)* | **$0** | Sends pipeline `IN_PROGRESS` / `SUCCESSFUL` events (or trigger via built-in simulator). |
| **AWS Signals (Until Sandbox)** | **Built-in ASFF & EventBridge Simulator** | **$0** | Fires authentic AWS Security Hub ASFF JSON findings locally. |

---

## 2. When You Receive AWS Sandbox / Dev Access Later

AWS provides native trials/free tiers for live testing (**enable a $1 AWS Billing Alarm first and turn off trials before day 15/30**):
- **GuardDuty:** 30-day free trial per account/region.
- **Security Hub:** 30-day free trial (CSPM essentials).
- **Inspector:** 15-day free trial.
- **EventBridge:** Default bus is free.
- **Lambda:** Always Free Tier (1M requests/month).
- **S3 Object Lock (WORM):** Free-tier 5 GB / 12 months (no extra fee for Object Lock).

To connect live AWS later:
1. Route Security Hub ASFF events via EventBridge API Destination (or SQS/Lambda) to `POST /api/ingest/asff`.
2. Configure `S3_WORM_BUCKET_NAME` (with Object Lock enabled at bucket creation) for immutable PCI archive uploads.
3. Explicitly review and set `BREAK_GLASS_LIVE_ENABLED=true` only in an isolated test account.
