# Part 1 Fit Within the 8-Part Product Roadmap

## Purpose
This project implements **Part 1** of a broader **8-part Cloud Security, Compliance & Operations platform** for a client running containerized and serverless payment/payout workloads on AWS (`ECS Fargate`, `ECR`, `ALB + WAF`, `Lambda`, `Bitbucket Pipelines`) under **PCI DSS** compliance.

---

## What Part 1 Owns (Bounded Scope)

Part 1 focuses strictly on the **Blue Team Detection -> Central Security Hub -> Context-Enriched Triage -> Alerting / Guarded Break-Glass -> Immutable Incident Register** loop:

1. **Ingest:** Accept normalized **AWS Security Hub ASFF** findings (`GuardDuty`, `Inspector`, `Security Hub PCI DSS`) and custom **EventBridge** security signals (`deploy key outside pipeline`, `root login`, `IAM changes`, `WAF spikes`).
2. **Track Context:** Maintain live **Known IPs**, **Bitbucket Pipeline Deploy Windows**, and **Asset Owners** in the **Context Store**.
3. **Triage:** Run deterministic **P1 / P2 / P3** scoring + enrichment, generate a concise **plain-English summary** via local `Ollama` (with deterministic fallback), and log an immutable **Incident Register** entry.
4. **Act & Notify:**
   - **P1 / P2:** Immediate phone/SMS alert (`Twilio` Free Trial / `PagerDuty` Free Tier).
   - **P3:** Daily digest (`Slack` Free Webhook / Email formatter).
   - **P1 Severe Containment:** Guarded **Break-glass SSM Automation** playbooks (`waf_block_all`, `pause_payouts`, `disable_key`, `scale_to_0`) with strict human confirmation & dry-run protection.
   - **Compliance Proof:** Tamper-evident hash-chained register + `S3 Object Lock (WORM)` adapter for PCI DSS & partner bank audits.

---

## Clean Interface Boundaries for Parts 2–8

Because Parts 2–8 are not scoped yet, Part 1 exposes clean decoupled boundaries so future modules plug in without rewriting Part 1:
- **Ingestion Adapter (`SignalSourceAdapter`):** Today supports local ASFF JSON / EventBridge / Bitbucket webhooks + realistic Blue Team simulator; future AWS EventBridge SQS/Lambda ingestion implements the same schema.
- **Context Store Provider (`ContextStoreRepository`):** Today backed by local SQLite; future DynamoDB/RDS implementation drops behind the same repository interface.
- **Incident Register Sink (`ImmutableRegisterSink`):** Today writes append-only SHA-256 hash-chained records locally; future S3 Object Lock (`WORM`) writes the exact same canonical JSON payload.
- **Break-Glass Runner (`SsmPlaybookRunner`):** Today defaults to safe `dry_run` simulation; future live `boto3` SSM Automation executes only when explicitly armed and human-approved.
