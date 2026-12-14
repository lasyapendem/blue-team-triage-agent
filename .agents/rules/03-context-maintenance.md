---
description: Living context rule ensuring docs/ and tests stay synchronized with code changes so knowledge never drifts out of the repository.
---

# Living Context Maintenance

1. Keep `README.md` concise as a directory index; place detailed rules, contracts, and runbooks in `docs/`.
2. Whenever you add or modify:
   - A triage rule or severity threshold -> update `docs/04-triage-scoring-rules.md` and add a Pytest unit test.
   - An ingestion webhook or Context Store field -> update `docs/03-data-contracts.md` and Pydantic schemas.
   - A Break-glass playbook -> update `docs/05-break-glass-runbooks.md` and test both dry-run and approval gates.
3. Do not leave stale design assumptions undocumented in chat only—persist architectural decisions in `docs/`.
