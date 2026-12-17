"""Triage Agent orchestrator: enrich -> deterministic score -> summarize -> log register."""

import json
import logging

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models.finding import SecurityFinding, TriageResult
from app.services.context_store import enrich_finding_context
from app.services.events import event_bus
from app.services.incident_register import append_register_entry
from app.services.rag import index_triaged_finding
from app.services.triage.scorer import score_finding
from app.services.triage.summarizer import generate_plain_english_briefing

logger = logging.getLogger(__name__)


def triage_finding(
    db: Session,
    *,
    finding_uid: str,
    model_override: str | None = None,
) -> TriageResult:
    """Execute full Blue Team triage on one finding and append to the Incident Register."""
    finding = db.scalar(
        select(SecurityFinding)
        .options(selectinload(SecurityFinding.triage_result))
        .where(SecurityFinding.finding_uid == finding_uid)
    )
    if not finding:
        raise ValueError(f"Finding '{finding_uid}' not found.")

    if finding.triage_result is not None:
        return finding.triage_result

    ctx = enrich_finding_context(db, finding)
    decision = score_finding(finding, ctx)
    summary, next_steps, model_name, gen_mode = generate_plain_english_briefing(
        finding, ctx, decision, model_override=model_override
    )

    triage = TriageResult(
        finding_id=finding.id,
        severity_score=decision.severity_score,
        matched_rule=decision.matched_rule,
        scoring_reason=decision.scoring_reason,
        ip_status=ctx.ip_status,
        deploy_status=ctx.deploy_status,
        is_pci_scope=ctx.is_pci_scope,
        enrichment_json=json.dumps(ctx.to_dict(), ensure_ascii=False, default=str),
        recommended_channel=decision.recommended_channel,
        recommended_break_glass=decision.recommended_break_glass,
        plain_english_summary=summary,
        recommended_next_steps_json=json.dumps(next_steps, ensure_ascii=False),
        model_name=model_name,
        generation_mode=gen_mode,
    )
    db.add(triage)
    finding.triage_status = "triaged"
    db.commit()
    db.refresh(triage)

    append_register_entry(
        db,
        finding=finding,
        event_kind="triage_recorded",
        severity_score=decision.severity_score,
        summary=summary,
        evidence_payload={
            "matched_rule": decision.matched_rule,
            "scoring_reason": decision.scoring_reason,
            "enrichment": ctx.to_dict(),
            "recommended_break_glass": decision.recommended_break_glass,
            "recommended_next_steps": next_steps,
        },
    )
    try:
        index_triaged_finding(finding, triage, next_steps)
    except Exception as exc:
        logger.warning("RAG indexing skipped for %s: %s", finding.finding_uid, exc)

    event_bus.publish_event(
        "finding_triaged",
        {
            "finding_uid": finding.finding_uid,
            "severity_score": decision.severity_score,
            "matched_rule": decision.matched_rule,
            "title": finding.title,
            "service_name": finding.service_name,
            "generation_mode": gen_mode,
        },
    )
    return triage


def list_triaged_findings(db: Session, severity: str | None = None, limit: int = 100) -> list[SecurityFinding]:
    """Return findings with loaded triage results, optionally filtered by P1/P2/P3."""
    stmt = (
        select(SecurityFinding)
        .options(selectinload(SecurityFinding.triage_result))
        .execution_options(populate_existing=True)
        .order_by(SecurityFinding.created_at.desc(), SecurityFinding.id.desc())
    )
    if severity:
        stmt = stmt.join(TriageResult, TriageResult.finding_id == SecurityFinding.id).where(
            TriageResult.severity_score == severity.upper()
        )
    return list(db.scalars(stmt.limit(limit)).all())
