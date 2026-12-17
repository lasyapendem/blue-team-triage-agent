# System Architecture — Blue Team Security Triage Agent

## 1. End-to-End Pipeline

```mermaid
flowchart LR
    subgraph Signals["1. Signal Sources"]
        CT["CloudTrail (keys & users)"]
        VPC["VPC Flow + DNS logs"]
        WAF["ALB + WAF logs"]
        APP["App logs (pino -> Firehose -> S3 WORM)"]
        BB["Bitbucket Pipeline Events"]
    end

    subgraph Detection["2. Detection"]
        GD["GuardDuty (Anomalies + ECS Fargate)"]
        EB["EventBridge Rules (root, IAM, deploy key, WAF spike)"]
        IN["Inspector (ECR image CVEs)"]
    end

    subgraph Hub["3. Central Aggregation"]
        SH["AWS Security Hub (PCI DSS + ASFF)"]
    end

    subgraph Triage["4. Triage Agent (Backend Core)"]
        CTX[("Context Store: Known IPs, Deploys, Owners")]
        SC["Deterministic P1/P2/P3 Scorer"]
        LLM["Ollama Plain-English Summarizer (Fallback Ready)"]
    end

    subgraph Actions["5. People & Actions"]
        PAGE["P1 / P2 -> Phone Page (Twilio / PagerDuty)"]
        BG["Break-Glass (SSM Automation): WAF block | Pause payouts | Disable key | Scale to 0"]
        DIG["P3 -> Daily Digest (Slack / Email)"]
        REG[("Incident Register: Hash-chained + S3 WORM")]
    end

    Signals --> Detection
    BB --> CTX
    GD --> SH
    EB --> SH
    IN --> SH
    SH -->|ASFF JSON| SC
    CTX --> SC
    SC --> LLM
    LLM --> PAGE
    LLM --> DIG
    LLM --> REG
    PAGE -.->|Human Approval / Guarded Trigger| BG
    BG --> REG
```

---

## 2. Component Responsibilities

1. **Ingestion Layer (`backend/app/services/ingestion/`, `backend/app/api/routes/ingest.py`)**
   - Normalizes incoming **ASFF JSON** findings (`GuardDuty`, `Inspector`, `Security Hub`), custom **EventBridge** alerts, and **Bitbucket** pipeline webhooks.
   - Supports synchronous (`201`) and non-blocking queued asynchronous (`?async_mode=true` -> `202 Accepted` background worker) triage + live SSE push (`GET /api/events/stream`).
   - Preserves original raw event payload for auditability.
2. **Context Store (`backend/app/services/context_store/`)**
   - **`known_ips`**: IPv4/CIDR allowlist (`Office VPN`, `Bitbucket Runner`, `Partner Bank`).
   - **`deploy_windows`**: Active and historical CI/CD deployment windows updated automatically via Bitbucket webhooks.
   - **`asset_owners`**: Maps AWS resource IDs / service names to owning team, on-call phone number, Slack channel, and `is_pci_scope` flag.
3. **Triage Engine (`backend/app/services/triage/`)**
   - **Enrichment:** Looks up IP trust, active Bitbucket deploy overlap, key/user identity, and asset owner.
   - **Deterministic Scoring:** Evaluates exact Python rules (`04-triage-scoring-rules.md`) to assign `P1`, `P2`, or `P3` and recommend Break-glass if warranted.
   - **Plain-English Briefing:** Calls local `Ollama` (`OLLAMA_MODEL`) using a strict JSON prompt; falls back to deterministic template synthesis if Ollama is offline.
4. **Notification & Action Dispatchers (`backend/app/services/alerting/`, `backend/app/services/break_glass/`)**
   - **P1 / P2 Page:** Dispatches SMS / Voice alert via `Twilio` (or `PagerDuty` webhook), honoring `ALERT_DRY_RUN=true` when keys are absent, with **Alert Storm Cooldown Deduplication** (`ALERT_COOLDOWN_MINUTES`, default 15m -> `suppressed_cooldown`).
   - **P3 Daily Digest:** Tracks `TriageResult.digested_at` and runs an automated background scheduler (`scheduler.py`, configurable via `P3_DIGEST_INTERVAL_MINUTES`) to batch undigested P3 items into one Slack webhook digest without duplicates.
   - **Break-Glass Runner:** Executes `waf_block_all`, `pause_payouts`, `disable_key`, or `scale_to_0` only via JWT-authenticated `Incident Manager` approval (`approved_by` stamped server-side; `dry_run` by default; `boto3` SSM only when `BREAK_GLASS_LIVE_ENABLED=true`).
5. **Security & Access Control Layer (`backend/app/api/deps.py`, `backend/app/services/auth/`)**
   - **JWT + RBAC:** HS256 signed session tokens with two roles (`Incident Manager` for write/containment/simulation and `Viewer` for read-only observation).
   - **Webhook & Signal Auth:** Bitbucket deploys validate `X-Hub-Signature-256` HMAC-SHA256 / `X-Webhook-Secret`; ASFF & EventBridge ingestion validate `X-API-Key`, `X-Hub-Signature-256` HMAC-SHA256, or `Incident Manager` Bearer JWT.
6. **Immutable Incident Register & Compliance Reports (`backend/app/services/incident_register/`, `backend/app/services/reporting/`)**
   - Append-only table storing `prev_hash` + `record_hash` (SHA-256 chain) so tampering with historical incidents is detectable immediately.
   - Supports exporting canonical JSON evidence bundles to `S3 Object Lock (WORM)` when AWS is connected, plus downloadable **PDF** and **Markdown** forensic & PCI compliance audit reports (`/api/reports/*`).
7. **Local RAG Historical Incident Memory (`backend/app/services/rag/`)**
   - Persistent **ChromaDB** vector store embedded via `sentence-transformers/all-MiniLM-L6-v2` indexing curated Blue Team runbooks, resolved findings, and Break-Glass outcomes (`/api/rag/*`) to surface similar past incidents inside Triage investigations.
8. **Local Blue Team Simulator (`backend/app/services/simulator/`)**
   - Fires authentic ASFF & EventBridge events covering all 5 signal sources so the entire workflow works locally with `$0` AWS spend.
