"""Phase 5 / 1.2 tests: Real-time SSE stream, async 202 ingestion queue, and scheduled P3 digests."""

import asyncio
import json

import httpx
from alembic import command
from sqlalchemy import inspect
from sqlalchemy.orm import sessionmaker

from app.database.init_db import get_alembic_config
from app.database.session import build_engine, detect_database_backend, normalize_database_url
from app.services.alerting import run_scheduled_p3_digest_once
from app.services.events import event_bus


def test_async_mode_ingest_returns_202_and_completes_background_triage(client, manager_headers, monkeypatch):
    monkeypatch.setattr(
        "app.services.triage.summarizer.httpx.post",
        lambda *a, **k: (_ for _ in ()).throw(httpx.ConnectError("offline")),
    )

    resp = client.post(
        "/api/ingest/eventbridge?async_mode=true",
        headers=manager_headers,
        json={
            "rule_name": "deploy_key_outside_pipeline",
            "source_ip": "203.0.113.77",
            "actor": "bitbucket-deploy-bot",
            "access_key_id": "AKIAIOSFODNN7EXAMPLE",
            "service_name": "payout-service",
            "summary": "Async queued deploy key outside Bitbucket window.",
        },
    )
    assert resp.status_code == 202
    body = resp.json()
    assert body["status"] == "accepted"
    assert body["queued"] == 1
    uid = body["finding_uids"][0]

    # BackgroundTasks executed synchronously on TestClient exit/flush -> finding is now triaged & registered
    detail = client.get(f"/api/findings/{uid}", headers=manager_headers)
    assert detail.status_code == 200
    f = detail.json()
    assert f["triage_status"] == "triaged"
    assert f["triage_result"]["severity_score"] == "P1"
    assert f["triage_result"]["matched_rule"] == "deploy_key_outside_pipeline"


def test_sse_stream_requires_auth_and_broadcasts_live_events(client, manager_headers):
    # Unauthenticated SSE stream must be rejected with 401
    assert client.get("/api/events/stream?max_events=1").status_code == 401

    # Verify authenticated SSE stream opens, sends 'connected', and unsubscribes cleanly
    with client.stream("GET", "/api/events/stream?max_events=1", headers=manager_headers) as stream:
        assert stream.status_code == 200
        assert stream.headers["content-type"].startswith("text/event-stream")
        raw = "".join(stream.iter_text())
    assert "event: connected" in raw
    assert '"status": "ok"' in raw
    assert event_bus.subscriber_count() == 0

    # Verify cross-thread EventBus dispatch delivers live triage JSON frames
    loop = asyncio.new_event_loop()
    try:
        sub_id, queue = event_bus.subscribe(loop)
        event_bus.publish_event(
            "finding_triaged",
            {"finding_uid": "fnd-sse-001", "severity_score": "P1", "title": "Root console login"},
        )
        loop.run_until_complete(asyncio.sleep(0))
        msg = queue.get_nowait()
        assert msg["event"] == "finding_triaged"
        assert msg["data"]["finding_uid"] == "fnd-sse-001"
        assert msg["data"]["severity_score"] == "P1"
        assert json.dumps(msg)
    finally:
        event_bus.unsubscribe(sub_id)
        loop.close()


def test_scheduled_p3_digest_marks_digested_at_and_skips_empty_batches(client, db_session, manager_headers, monkeypatch):
    monkeypatch.setattr(
        "app.services.triage.summarizer.httpx.post",
        lambda *a, **k: (_ for _ in ()).throw(httpx.ConnectError("offline")),
    )

    sim_p3 = client.post(
        "/api/simulate/run",
        headers=manager_headers,
        json={"scenario_key": "expected_deploy_iam_change"},
    )
    assert sim_p3.status_code == 201
    p3_uid = sim_p3.json()["finding_uid"]
    assert sim_p3.json()["triage_result"]["digested_at"] is None

    session_factory = sessionmaker(
        bind=db_session.get_bind(),
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )

    # First scheduler cycle picks up unsent P3 and marks digested_at
    first_delivery = run_scheduled_p3_digest_once(session_factory=session_factory)
    assert first_delivery is not None
    assert first_delivery.channel == "slack_digest"
    assert p3_uid in first_delivery.message_preview

    db_session.expire_all()
    refreshed = client.get(f"/api/findings/{p3_uid}", headers=manager_headers).json()
    assert refreshed["triage_result"]["digested_at"] is not None

    # Second scheduler cycle sees zero unsent P3 findings -> returns None cleanly (no spam)
    second_delivery = run_scheduled_p3_digest_once(session_factory=session_factory)
    assert second_delivery is None


def test_alembic_migrations_match_models_and_normalize_postgres_urls(tmp_path):
    assert normalize_database_url("postgres://user:pw@db:5432/app") == "postgresql+psycopg://user:pw@db:5432/app"
    assert normalize_database_url("postgresql://user:pw@db:5432/app") == "postgresql+psycopg://user:pw@db:5432/app"
    assert detect_database_backend("postgresql://user:pw@db:5432/app") == "postgresql"
    assert detect_database_backend("sqlite:///./data/test.db") == "sqlite"

    db_path = tmp_path / "alembic_schema.db"
    cfg = get_alembic_config(f"sqlite:///{db_path.as_posix()}")
    command.upgrade(cfg, "head")
    command.check(cfg)

    eng = build_engine(f"sqlite:///{db_path.as_posix()}")
    try:
        tables = set(inspect(eng).get_table_names())
    finally:
        eng.dispose()
    assert {
        "user_accounts",
        "known_ips",
        "deploy_windows",
        "asset_owners",
        "security_findings",
        "triage_results",
        "alert_deliveries",
        "break_glass_actions",
        "incident_register",
        "alembic_version",
    }.issubset(tables)

    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
