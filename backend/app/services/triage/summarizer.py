"""Plain-English briefing generator using local Ollama with graceful deterministic fallback."""

import json
import logging
from typing import Any

import httpx

from app.core.config import get_settings
from app.models.finding import SecurityFinding
from app.services.context_store import EnrichmentContext
from app.services.triage.scorer import TriageDecision

logger = logging.getLogger(__name__)

TRIAGE_SYSTEM_PROMPT = """You are a Blue Team Security Triage Assistant.
Summarize the verified security finding and enrichment context in crisp plain English for an on-call engineer.
STRICT RULES:
1. Never change or contradict the deterministic P1/P2/P3 severity_score provided.
2. Never invent IP addresses, IAM key IDs, owner names, or deploy pipelines.
3. Return ONLY a JSON object:
{
  "plain_english_summary": "3-4 concise sentences covering what happened, Context Store check (deploy/IP/owner), why it scored P1/P2/P3, and immediate advice.",
  "recommended_next_steps": ["step 1", "step 2", "step 3"]
}"""


def _deterministic_summary(
    finding: SecurityFinding,
    ctx: EnrichmentContext,
    decision: TriageDecision,
) -> tuple[str, list[str]]:
    owner_txt = (
        f"Owner: {ctx.asset_owner['owner_name']} ({ctx.asset_owner['owner_team']})"
        if ctx.asset_owner
        else f"Service: {finding.service_name or finding.resource_id or 'Unspecified resource'}"
    )
    deploy_txt = (
        f"Active Bitbucket deploy detected ({ctx.deploy_detail.get('repository_slug')})"
        if ctx.deploy_status == "active_deploy" and ctx.deploy_detail
        else "No active Bitbucket deploy window matched"
    )
    ip_txt = (
        f"Source IP {finding.source_ip} ({ctx.ip_status}"
        + (f": {ctx.matched_ip_label}" if ctx.matched_ip_label else "")
        + ")"
        if finding.source_ip
        else "No source IP present"
    )

    summary = (
        f"[{decision.severity_score}] {finding.title} (detected by {finding.source_detector}). "
        f"{owner_txt}. Context check: {deploy_txt}; {ip_txt}. "
        f"Deterministic rule '{decision.matched_rule}': {decision.scoring_reason}"
    )

    steps = []
    if decision.recommended_break_glass:
        steps.append(
            f"Review and approve Break-Glass playbook '{decision.recommended_break_glass}' if threat is confirmed."
        )
    if decision.severity_score in {"P1", "P2"}:
        steps.append("Verify activity directly with the asset owner / on-call Incident Manager.")
    else:
        steps.append("Include in daily Slack digest for routine engineering review.")
    steps.append("Preserve audit entry in the immutable Incident Register for PCI evidence.")
    return summary, steps


def generate_plain_english_briefing(
    finding: SecurityFinding,
    ctx: EnrichmentContext,
    decision: TriageDecision,
    *,
    model_override: str | None = None,
) -> tuple[str, list[str], str, str]:
    """Return (summary, next_steps, model_name, generation_mode)."""
    settings = get_settings()
    chosen_model = model_override or settings.ollama_model
    fallback_summary, fallback_steps = _deterministic_summary(finding, ctx, decision)

    packet: dict[str, Any] = {
        "finding_uid": finding.finding_uid,
        "detector": finding.source_detector,
        "rule_or_type": finding.rule_or_type,
        "title": finding.title,
        "description": finding.description,
        "source_ip": finding.source_ip,
        "actor": finding.actor,
        "access_key_id": finding.access_key_id,
        "service_name": finding.service_name,
        "enrichment": ctx.to_dict(),
        "deterministic_decision": {
            "severity_score": decision.severity_score,
            "matched_rule": decision.matched_rule,
            "scoring_reason": decision.scoring_reason,
            "recommended_break_glass": decision.recommended_break_glass,
        },
    }

    try:
        resp = httpx.post(
            f"{settings.ollama_base_url.rstrip('/')}/api/chat",
            json={
                "model": chosen_model,
                "stream": False,
                "format": "json",
                "options": {"temperature": 0.1},
                "messages": [
                    {"role": "system", "content": TRIAGE_SYSTEM_PROMPT},
                    {"role": "user", "content": json.dumps(packet, default=str)},
                ],
            },
            timeout=httpx.Timeout(
                connect=1.0,
                read=float(settings.ollama_timeout_seconds),
                write=5.0,
                pool=2.0,
            ),
        )
        resp.raise_for_status()
        content = resp.json().get("message", {}).get("content", "")
        parsed = json.loads(content)
        summary = str(parsed.get("plain_english_summary") or "").strip()
        steps = parsed.get("recommended_next_steps")
        if summary and isinstance(steps, list) and steps:
            return summary, [str(s) for s in steps[:5]], chosen_model, "ollama"
    except Exception as exc:
        logger.info("Using deterministic summary fallback (Ollama unavailable or non-JSON): %s", exc)

    return fallback_summary, fallback_steps, chosen_model, "deterministic_fallback"
