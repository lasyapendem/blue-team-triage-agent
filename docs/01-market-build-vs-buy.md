# Market & Build-vs-Buy Research Summary

## Core Engineering Principle
Before writing code for a client security platform, evaluate **what AWS already provides natively**, **what commercial/open-source products exist**, and **where our custom code actually creates unique business value**.

---

## 1. Market Comparison Matrix

### A. AWS Native Security Stack (Configure & Connect — Do Not Rebuild)
| Service | Role in Architecture | Free Trial / Tier | Why Not Rebuild |
| --- | --- | --- | --- |
| **Amazon GuardDuty** | CloudTrail, VPC Flow/DNS, & ECS Fargate runtime anomaly detection | 30-day free trial per account/region | ML threat intel + AWS telemetry built-in. |
| **Amazon Inspector** | Continuous CVE scanning of ECR images, EC2, Lambdas | 15-day free trial | Managed CVE feed & image scanning out-of-the-box. |
| **Amazon EventBridge** | Real-time rules (`root login`, `IAM change`, `deploy key`, `WAF spike`) | Default bus free | Sub-second native AWS event routing. |
| **AWS Security Hub** | Central aggregator with **PCI DSS (3.2.1 / 4.0.1)** & **ASFF** standard | 30-day free trial (CSPM) | Single normalized schema (`ASFF`) for all findings. |
| **AWS SSM Automation** | Infrastructure containment playbooks | Pay-per-step (negligible) | Safe audited AWS control-plane execution. |
| **AWS S3 Object Lock** | **WORM** immutable storage for PCI & bank audit evidence | Free-tier S3 5 GB / 12 mos (Object Lock no extra fee) | Root-proof compliance retention (`Compliance Mode`). |

### B. Commercial AI SOC & Enterprise Platforms
| Tool | What It Does | Why It Doesn't Replace Part 1 |
| --- | --- | --- |
| **Dropzone AI** | Autonomous AI SOC analyst sitting over SIEM/EDR alerts | Expensive SaaS; pulls alerts outside client AWS boundary; lacks custom Bitbucket + `pause_payouts` hooks. |
| **Wiz** | Agentless CNAPP & Security Graph attack paths | High enterprise cost; focuses on posture graphs rather than live Bitbucket deploy triage + Twilio/SSM break-glass. |
| **CrowdStrike Falcon (Charlotte AI)** | Runtime eBPF sensors + Next-Gen SIEM + Falcon Fusion SOAR | Heavy licensing and sensor rollout; overkill when GuardDuty Fargate monitoring is already native. |
| **Datadog Cloud SIEM** | Observability + APM + security workflows | Expensive per-GB ingestion; requires migrating logs out of S3/AWS. |
| **Tines / Torq** | Low-code/AI SOAR workflow builders | Extra paid SaaS vendor inside PCI audit scope. |
| **Panther** | S3 security data lake + Python SIEM detections | Built for massive SIEM querying, not lightweight Security Hub triage + SSM containment. |

### C. Open-Source Alternatives
| Tool | License | Role | Tradeoff |
| --- | --- | --- | --- |
| **Tracecat** | AGPL-3.0 | AI-native open-source SOAR | Strong workflow concept, but requires hosting extra infra/DBs + AGPL-3.0 constraints for client products + custom AWS/Bitbucket logic anyway. |
| **Shuffle SOAR** | AGPL-3.0 | Visual drag-and-drop SOAR | Heavy OpenSearch/Docker footprint; clunky LLM context enrichment. |
| **Wazuh** | GPL-2.0 | Full endpoint/SIEM cluster | Redundant with AWS GuardDuty + Inspector + Security Hub. |
| **Prowler** | Apache-2.0 | Multi-cloud PCI/CIS posture scanner | Great **optional supplement** for periodic AWS audits, but not a real-time triage or paging agent. |

### D. Alerting & Paging
| Tool | Free Allowance | Best Role in Part 1 |
| --- | --- | --- |
| **Twilio** | Free Trial credits (verified numbers) | **$0 prototype & low-cost P1/P2 SMS + Voice paging** (no monthly platform fee). |
| **PagerDuty** | Free up to 5 users, 1 schedule, 100 alerts/mo | Production on-call schedule & multi-person escalation if client already uses PagerDuty. |
| **AWS Incident Manager** | ~$7/mo per active response plan (includes 100 SMS/voice) | 100% AWS-native option inside PCI boundary. |
| **Slack Incoming Webhooks** | Free plan (up to 10 integrations, 90-day history) | **$0 P3 Daily Digest** channel without alert fatigue. |

---

## 2. Our Exact Value Gap (Why Build Part 1)

AWS Security Hub solves aggregation, **but leaves four real gaps**:
1. **No Business Context:** Security Hub does not know whether a Bitbucket deploy is currently running, whether an IP belongs to your office VPN, or which team owns a service.
2. **Alert Fatigue:** Raw ASFF JSON cannot separate *"wake up the Incident Manager at 3 AM"* from *"Expected deploy noise — batch into tomorrow's Slack digest."*
3. **Human Readability:** On-call engineers receive unreadable raw JSON instead of a crisp 4-sentence plain-English diagnosis.
4. **Domain-Specific Containment:** Off-the-shelf tools lack guarded, PCI-logged hooks for custom business brakes like `pause_payouts` alongside AWS `waf_block_all`, `disable_key`, and `scale_to_0`.
