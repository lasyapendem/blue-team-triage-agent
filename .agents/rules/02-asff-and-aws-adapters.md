---
description: Conventions for AWS Security Hub ASFF parsing, EventBridge normalization, and keeping live AWS boto3 connectors decoupled from local $0 simulation.
---

# AWS ASFF & Adapter Conventions

1. **Canonical Envelope:** Normalize GuardDuty, Inspector, Security Hub PCI DSS, and custom EventBridge inputs into one clean internal finding model matching `docs/03-data-contracts.md`.
2. **Graceful Missing Fields:** Real AWS ASFF payloads vary by detector (`GuardDuty` vs `Inspector` vs `Security Hub`). Never crash if `Resources[0].Details`, `source_ip`, or `ProductFields` keys are absent.
3. **Adapter Boundary:** Keep local dry-run / SQLite implementations behind clear interfaces (`SignalSourceAdapter`, `ImmutableRegisterSink`, `SsmPlaybookRunner`) so real `boto3` AWS implementations plug in cleanly without changing triage logic.
4. **No Fake Cloud Claims:** Never claim local simulator data came from live AWS GuardDuty or Security Hub; tag simulated inputs explicitly (`is_simulated=true`).
