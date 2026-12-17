"""P1/P2 Twilio (SMS, Voice Phone Page, WhatsApp Sandbox) & PagerDuty and P3 Slack daily digest alerting."""

from datetime import datetime, timedelta, timezone
import html
import logging
import urllib.parse

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.config import get_settings
from app.models.actions import AlertDelivery
from app.models.finding import SecurityFinding, TriageResult
from app.services.events import event_bus

logger = logging.getLogger(__name__)


def _send_twilio_sms(
    *, account_sid: str, auth_token: str, from_number: str, recipient: str, message: str
) -> tuple[str, str, str]:
    url = f"https://api.twilio.com/2010-04-01/Accounts/{account_sid}/Messages.json"
    try:
        resp = httpx.post(
            url,
            auth=(account_sid, auth_token),
            data={"From": from_number, "To": recipient, "Body": message},
            timeout=10.0,
        )
        status = "sent" if resp.status_code in {200, 201} else "failed"
        err_detail = getattr(resp, "text", "")[:180] if status == "failed" else ""
        provider_resp = f"HTTP {resp.status_code}" + (f": {err_detail}" if err_detail else "")
        return "twilio_sms", status, provider_resp
    except httpx.HTTPError as exc:
        return "twilio_sms", "failed", str(exc)


def _send_twilio_voice(
    *,
    account_sid: str,
    auth_token: str,
    from_number: str,
    recipient: str,
    message: str,
    fallback_voice_url: str,
    severity_score: str = "P1",
    service_name: str = "unknown",
    title: str = "",
) -> tuple[str, str, str]:
    url = f"https://api.twilio.com/2010-04-01/Accounts/{account_sid}/Calls.json"
    safe_speech = html.escape(message[:320])
    twiml = f"<Response><Say voice=\"alice\">{safe_speech}</Say></Response>"
    voice_url = fallback_voice_url.strip()
    if "handler.twilio.com/twiml" in voice_url:
        sep = "&" if "?" in voice_url else "?"
        qs = urllib.parse.urlencode(
            {
                "sev": severity_score,
                "svc": service_name or "cloud-service",
                "msg": (title or message)[:160],
            }
        )
        voice_url = f"{voice_url}{sep}{qs}"
    try:
        resp = httpx.post(
            url,
            auth=(account_sid, auth_token),
            data={"From": from_number, "To": recipient, "Twiml": twiml},
            timeout=10.0,
        )
        # Newer Twilio Trial accounts reject inline Twiml parameter; retry with allowed Url parameter
        if resp.status_code == 400 and "disallowed parameters" in getattr(resp, "text", "").lower():
            resp = httpx.post(
                url,
                auth=(account_sid, auth_token),
                data={"From": from_number, "To": recipient, "Url": voice_url},
                timeout=10.0,
            )
        status = "sent" if resp.status_code in {200, 201} else "failed"
        err_detail = getattr(resp, "text", "")[:180] if status == "failed" else ""
        provider_resp = f"HTTP {resp.status_code}" + (f": {err_detail}" if err_detail else "")
        return "twilio_voice", status, provider_resp
    except httpx.HTTPError as exc:
        return "twilio_voice", "failed", str(exc)


def _send_twilio_whatsapp(
    *, account_sid: str, auth_token: str, whatsapp_from: str, recipient: str, message: str
) -> tuple[str, str, str]:
    url = f"https://api.twilio.com/2010-04-01/Accounts/{account_sid}/Messages.json"
    from_val = whatsapp_from if whatsapp_from.startswith("whatsapp:") else f"whatsapp:{whatsapp_from}"
    to_val = recipient if recipient.startswith("whatsapp:") else f"whatsapp:{recipient}"
    try:
        resp = httpx.post(
            url,
            auth=(account_sid, auth_token),
            data={"From": from_val, "To": to_val, "Body": message},
            timeout=10.0,
        )
        status = "sent" if resp.status_code in {200, 201} else "failed"
        err_detail = getattr(resp, "text", "")[:180] if status == "failed" else ""
        provider_resp = f"HTTP {resp.status_code}" + (f": {err_detail}" if err_detail else "")
        return "twilio_whatsapp", status, provider_resp
    except httpx.HTTPError as exc:
        return "twilio_whatsapp", "failed", str(exc)


def _send_pagerduty(
    *, routing_key: str, finding: SecurityFinding, severity_score: str, message: str
) -> tuple[str, str, str]:
    pd_payload = {
        "routing_key": routing_key,
        "event_action": "trigger",
        "dedup_key": finding.finding_uid,
        "payload": {
            "summary": message,
            "severity": "critical" if severity_score == "P1" else "error",
            "source": finding.source_detector,
        },
    }
    try:
        resp = httpx.post("https://events.enqueue.pagerduty.com/v2/enqueue", json=pd_payload, timeout=10.0)
        status = "sent" if resp.status_code in {200, 202} else "failed"
        err_detail = getattr(resp, "text", "")[:160] if status == "failed" else ""
        provider_resp = f"HTTP {resp.status_code}" + (f": {err_detail}" if err_detail else "")
        return "pagerduty", status, provider_resp
    except httpx.HTTPError as exc:
        return "pagerduty", "failed", str(exc)


def _build_dedup_key(finding: SecurityFinding, triage: TriageResult) -> str:
    service = (finding.service_name or "global").strip() or "global"
    origin = (finding.source_ip or finding.resource_id or "none").strip() or "none"
    return f"{triage.severity_score}:{triage.matched_rule}:{service}:{origin}"[:200]


def _find_recent_cooldown_match(db: Session, *, dedup_key: str, cooldown_minutes: int) -> AlertDelivery | None:
    if cooldown_minutes <= 0:
        return None
    latest = db.scalar(
        select(AlertDelivery)
        .where(
            AlertDelivery.dedup_key == dedup_key,
            AlertDelivery.status.in_(["sent", "dry_run"]),
        )
        .order_by(AlertDelivery.id.desc())
        .limit(1)
    )
    if not latest or not latest.created_at:
        return None
    prior_ts = latest.created_at if latest.created_at.tzinfo else latest.created_at.replace(tzinfo=timezone.utc)
    if prior_ts >= datetime.now(timezone.utc) - timedelta(minutes=cooldown_minutes):
        return latest
    return None


def _save_alert_delivery(
    db: Session,
    *,
    finding_id: int | None,
    channel: str,
    severity_score: str,
    recipient: str,
    status: str,
    dedup_key: str | None,
    message_preview: str,
    provider_response: str,
) -> AlertDelivery:
    row = AlertDelivery(
        finding_id=finding_id,
        channel=channel,
        severity_score=severity_score,
        recipient=recipient,
        status=status,
        dedup_key=dedup_key,
        message_preview=message_preview,
        provider_response=provider_response,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    event_bus.publish_event(
        "alert_dispatched",
        {
            "delivery_id": row.id,
            "channel": row.channel,
            "severity_score": row.severity_score,
            "recipient": row.recipient,
            "status": row.status,
            "dedup_key": row.dedup_key,
        },
    )
    return row


def dispatch_finding_alert(
    db: Session,
    *,
    finding: SecurityFinding,
    triage: TriageResult,
    enrichment_dict: dict,
) -> AlertDelivery | None:
    """Immediately page P1/P2 findings via Twilio/PagerDuty (with cooldown dedup); P3 waits for digest."""
    if triage.severity_score == "P3":
        return None

    settings = get_settings()
    dedup_key = _build_dedup_key(finding, triage)
    owner = enrichment_dict.get("asset_owner") or {}
    owner_phone = (owner.get("oncall_phone") or "").strip()
    if settings.default_incident_manager_phone and (not owner_phone or owner_phone.startswith("+1555")):
        recipient = settings.default_incident_manager_phone.strip()
    else:
        recipient = owner_phone or settings.default_incident_manager_phone or "incident-manager-dryrun"

    message = (
        f"[{triage.severity_score}] Blue Team Alert: {finding.title}. "
        f"Service={finding.service_name or 'unknown'}. {triage.plain_english_summary[:240]}"
    )

    cooldown_match = _find_recent_cooldown_match(
        db, dedup_key=dedup_key, cooldown_minutes=int(settings.alert_cooldown_minutes)
    )
    if cooldown_match is not None:
        return _save_alert_delivery(
            db,
            finding_id=finding.id,
            channel=cooldown_match.channel,
            severity_score=triage.severity_score,
            recipient=cooldown_match.recipient,
            status="suppressed_cooldown",
            dedup_key=dedup_key,
            message_preview=message,
            provider_response=(
                f"Alert storm cooldown ({settings.alert_cooldown_minutes}m): "
                f"deduplicated against delivery #{cooldown_match.id}."
            ),
        )

    mode = (settings.twilio_alert_channel or "auto").strip().lower()

    # Explicit PagerDuty mode when configured
    if mode == "pagerduty" and not settings.alert_dry_run and settings.pagerduty_routing_key:
        channel, status, provider_resp = _send_pagerduty(
            routing_key=settings.pagerduty_routing_key,
            finding=finding,
            severity_score=triage.severity_score,
            message=message,
        )
        return _save_alert_delivery(
            db,
            finding_id=finding.id,
            channel=channel,
            severity_score=triage.severity_score,
            recipient="pagerduty-oncall",
            status=status,
            dedup_key=dedup_key,
            message_preview=message,
            provider_response=provider_resp,
        )

    # 1. Twilio (SMS / Voice Phone Page / WhatsApp Sandbox) if configured and ALERT_DRY_RUN=false
    if (
        not settings.alert_dry_run
        and settings.twilio_account_sid
        and settings.twilio_auth_token
        and recipient.startswith("+")
        and (settings.twilio_from_number or mode == "whatsapp")
    ):
        if mode == "whatsapp":
            channel, status, provider_resp = _send_twilio_whatsapp(
                account_sid=settings.twilio_account_sid,
                auth_token=settings.twilio_auth_token,
                whatsapp_from=settings.twilio_whatsapp_from,
                recipient=recipient,
                message=message,
            )
        elif mode == "voice":
            channel, status, provider_resp = _send_twilio_voice(
                account_sid=settings.twilio_account_sid,
                auth_token=settings.twilio_auth_token,
                from_number=settings.twilio_from_number,
                recipient=recipient,
                message=message,
                fallback_voice_url=settings.twilio_voice_url,
                severity_score=triage.severity_score,
                service_name=finding.service_name or "unknown",
                title=finding.title,
            )
        elif mode == "sms":
            channel, status, provider_resp = _send_twilio_sms(
                account_sid=settings.twilio_account_sid,
                auth_token=settings.twilio_auth_token,
                from_number=settings.twilio_from_number,
                recipient=recipient,
                message=message,
            )
        else:
            channel, status, provider_resp = _send_twilio_sms(
                account_sid=settings.twilio_account_sid,
                auth_token=settings.twilio_auth_token,
                from_number=settings.twilio_from_number,
                recipient=recipient,
                message=message,
            )
            if status == "failed" and "572006" in provider_resp:
                logger.info("Twilio SMS blocked by trial template rule (572006); placing Twilio Voice page call instead.")
                channel, status, provider_resp = _send_twilio_voice(
                    account_sid=settings.twilio_account_sid,
                    auth_token=settings.twilio_auth_token,
                    from_number=settings.twilio_from_number,
                    recipient=recipient,
                    message=message,
                    fallback_voice_url=settings.twilio_voice_url,
                    severity_score=triage.severity_score,
                    service_name=finding.service_name or "unknown",
                    title=finding.title,
                )

        # If Twilio still fails on trial restrictions and PagerDuty key is configured, fall back cleanly to PagerDuty
        if status == "failed" and settings.pagerduty_routing_key:
            logger.info("Twilio delivery failed (%s); routing P1/P2 page to PagerDuty.", provider_resp[:80])
            channel, status, provider_resp = _send_pagerduty(
                routing_key=settings.pagerduty_routing_key,
                finding=finding,
                severity_score=triage.severity_score,
                message=message,
            )
            recipient = "pagerduty-oncall"

        return _save_alert_delivery(
            db,
            finding_id=finding.id,
            channel=channel,
            severity_score=triage.severity_score,
            recipient=recipient,
            status=status,
            dedup_key=dedup_key,
            message_preview=message,
            provider_response=provider_resp,
        )

    # 2. PagerDuty Events API v2 if routing key configured and ALERT_DRY_RUN=false
    if not settings.alert_dry_run and settings.pagerduty_routing_key:
        channel, status, provider_resp = _send_pagerduty(
            routing_key=settings.pagerduty_routing_key,
            finding=finding,
            severity_score=triage.severity_score,
            message=message,
        )
        return _save_alert_delivery(
            db,
            finding_id=finding.id,
            channel=channel,
            severity_score=triage.severity_score,
            recipient="pagerduty-oncall",
            status=status,
            dedup_key=dedup_key,
            message_preview=message,
            provider_response=provider_resp,
        )

    # 3. Safe Dry-Run Audit Record
    return _save_alert_delivery(
        db,
        finding_id=finding.id,
        channel="twilio_sms",
        severity_score=triage.severity_score,
        recipient=recipient,
        status="dry_run",
        dedup_key=dedup_key,
        message_preview=message,
        provider_response="Simulated locally (ALERT_DRY_RUN=true or provider credentials not set).",
    )


def send_p3_slack_digest(
    db: Session,
    *,
    only_unsent: bool = True,
    skip_if_empty: bool = False,
) -> AlertDelivery | None:
    """Bundle undigested P3 findings into a single Slack daily digest without duplicate noise."""
    settings = get_settings()
    stmt = (
        select(SecurityFinding)
        .join(TriageResult, TriageResult.finding_id == SecurityFinding.id)
        .options(selectinload(SecurityFinding.triage_result))
        .where(TriageResult.severity_score == "P3")
    )
    if only_unsent:
        stmt = stmt.where(TriageResult.digested_at.is_(None))
    p3_findings = db.scalars(stmt.order_by(SecurityFinding.created_at.desc()).limit(25)).all()

    if skip_if_empty and not p3_findings:
        return None

    if not p3_findings:
        digest_text = "*Blue Team P3 Daily Digest*: 0 new undigested low-priority findings."
    else:
        lines = [f"*Blue Team P3 Daily Digest* ({len(p3_findings)} low-priority/expected events):"]
        for f in p3_findings:
            rule = f.triage_result.matched_rule if f.triage_result else "p3"
            lines.append(f"• `{f.finding_uid}` ({rule}): {f.title}")
        digest_text = "\n".join(lines)

    if not settings.alert_dry_run and settings.slack_webhook_url:
        try:
            resp = httpx.post(settings.slack_webhook_url, json={"text": digest_text}, timeout=10.0)
            status = "sent" if resp.status_code == 200 else "failed"
            err_detail = getattr(resp, "text", "")[:160] if status == "failed" else ""
            provider_resp = f"HTTP {resp.status_code}" + (f": {err_detail}" if err_detail else "")
        except httpx.HTTPError as exc:
            status = "failed"
            provider_resp = str(exc)
    else:
        status = "dry_run"
        provider_resp = "Simulated locally (ALERT_DRY_RUN=true or SLACK_WEBHOOK_URL unset)."

    if p3_findings and status in {"sent", "dry_run"}:
        digested_stamp = datetime.now(timezone.utc)
        for f in p3_findings:
            if f.triage_result is not None:
                f.triage_result.digested_at = digested_stamp

    return _save_alert_delivery(
        db,
        finding_id=None,
        channel="slack_digest",
        severity_score="P3",
        recipient="#blue-team-digest",
        status=status,
        dedup_key=None,
        message_preview=digest_text,
        provider_response=provider_resp,
    )


def list_alert_deliveries(db: Session, limit: int = 100) -> list[AlertDelivery]:
    return list(
        db.scalars(select(AlertDelivery).order_by(AlertDelivery.id.desc()).limit(limit)).all()
    )
