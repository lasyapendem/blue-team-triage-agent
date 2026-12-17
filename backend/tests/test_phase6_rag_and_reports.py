"""Phase 6 / Option C tests: genuine ChromaDB + all-MiniLM-L6-v2 RAG and PDF/Markdown exports."""

import httpx


def test_rag_semantic_retrieval_auto_indexing_and_rbac(client, manager_headers, viewer_headers, monkeypatch):
    monkeypatch.setattr(
        "app.services.triage.summarizer.httpx.post",
        lambda *a, **k: (_ for _ in ()).throw(httpx.ConnectError("offline")),
    )

    # Unauthenticated RAG access must fail with 401
    assert client.get("/api/rag/status").status_code == 401

    # Seed verified historical runbooks into ChromaDB via Incident Manager
    seed_resp = client.post("/api/rag/seed-defaults", headers=manager_headers)
    assert seed_resp.status_code == 201
    seed_data = seed_resp.json()
    assert seed_data["enabled"] is True
    assert seed_data["indexed_documents"] >= 5

    # Viewer cannot add or re-seed RAG documents (403 Forbidden), but CAN search & view status
    assert (
        client.post(
            "/api/rag/incidents",
            headers=viewer_headers,
            json={
                "title": "Unauthorized entry",
                "root_cause": "test root cause",
                "verified_fix": "test fix",
            },
        ).status_code
        == 403
    )
    assert client.post("/api/rag/seed-defaults", headers=viewer_headers).status_code == 403
    assert client.get("/api/rag/status", headers=viewer_headers).status_code == 200

    # Semantic search should retrieve HIST-BT-001 as closest runbook for deploy key exfiltration
    search = client.get("/api/rag/search?q=Bitbucket+deploy+key+used+outside+CI+pipeline", headers=viewer_headers)
    assert search.status_code == 200
    hits = search.json()
    assert len(hits) >= 1
    assert hits[0]["doc_id"] == "HIST-BT-001"
    assert hits[0]["similarity_score"] > 0.35

    # Manager adds custom resolved incident
    custom = client.post(
        "/api/rag/incidents",
        headers=manager_headers,
        json={
            "doc_id": "HIST-CUSTOM-77",
            "title": "S3 Bucket Public ACL Misconfiguration on Staging Exports",
            "severity_score": "P2",
            "matched_rule": "s3_public_acl",
            "service_name": "internal-reports",
            "root_cause": "Manual AWS Console test left bucket ACL public-read.",
            "verified_fix": "Enable S3 Block Public Access at account level and audit bucket policy.",
        },
    )
    assert custom.status_code == 201

    # Running Simulator auto-indexes finding; similar/{uid} returns related matches while excluding itself
    sim = client.post("/api/simulate/run", headers=manager_headers, json={"scenario_key": "deploy_key_outside_pipeline"})
    assert sim.status_code == 201
    uid = sim.json()["finding_uid"]

    similar = client.get(f"/api/rag/similar/{uid}?top_k=3", headers=manager_headers)
    assert similar.status_code == 200
    sim_matches = similar.json()
    assert len(sim_matches) >= 1
    assert all(m["finding_uid"] != uid for m in sim_matches)
    assert any(m["doc_id"] == "HIST-BT-001" for m in sim_matches)

    # Health endpoint exposes live RAG embedding count cleanly
    health = client.get("/api/health").json()
    assert health["rag_enabled"] is True
    assert health["rag_indexed_count"] >= 7


def test_markdown_and_pdf_finding_and_compliance_report_exports(client, manager_headers, viewer_headers, monkeypatch):
    monkeypatch.setattr(
        "app.services.triage.summarizer.httpx.post",
        lambda *a, **k: (_ for _ in ()).throw(httpx.ConnectError("offline")),
    )

    # Unauthenticated report download must return 401
    assert client.get("/api/reports/compliance?format=pdf").status_code == 401

    sim = client.post("/api/simulate/run", headers=manager_headers, json={"scenario_key": "deploy_key_outside_pipeline"})
    assert sim.status_code == 201
    uid = sim.json()["finding_uid"]

    bg = client.post(
        "/api/actions/break-glass/execute",
        headers=manager_headers,
        json={
            "finding_uid": uid,
            "playbook_id": "disable_key",
            "approval_reason": "Contain leaked Bitbucket deploy key immediately",
        },
    )
    assert bg.status_code == 201

    # Single Finding Markdown Report
    md_resp = client.get(f"/api/reports/finding/{uid}?format=md", headers=viewer_headers)
    assert md_resp.status_code == 200
    assert md_resp.headers["content-type"].startswith("text/markdown")
    md_text = md_resp.text
    assert uid in md_text
    assert "Lasya Manager (lasya.manager@blueteam.local)" in md_text
    assert "HIST-BT-001" in md_text

    # Single Finding PDF Report
    pdf_resp = client.get(f"/api/reports/finding/{uid}?format=pdf", headers=viewer_headers)
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")

    # Full PCI Compliance Audit Markdown + PDF Reports
    comp_md = client.get("/api/reports/compliance?format=md", headers=viewer_headers)
    assert comp_md.status_code == 200
    assert "VALID" in comp_md.text
    assert "disable_key" in comp_md.text

    comp_pdf = client.get("/api/reports/compliance?format=pdf", headers=viewer_headers)
    assert comp_pdf.status_code == 200
    assert comp_pdf.headers["content-type"] == "application/pdf"
    assert comp_pdf.content.startswith(b"%PDF-")
