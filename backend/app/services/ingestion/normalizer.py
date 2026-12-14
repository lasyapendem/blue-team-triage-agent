"""AWS Security Hub ASFF and EventBridge security signal normalization."""

from datetime import datetime, timezone
import json
import re
from typing import Any
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.finding import SecurityFinding
from app.schemas.ingestion import EventBridgeFindingInput

_IP_IN_TEXT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_AKIA_RE = re.compile(r"\b(AKIA[0-9A-Z]{8,20})\b")


def _parse_iso(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def _detect_source_detector(product_arn: str, raw: dict[str, Any]) -> str:
    lower_arn = product_arn.lower()
    if "guardduty" in lower_arn:
        return "guardduty"
    if "inspector" in lower_arn:
        return "inspector"
    if "securityhub" in lower_arn:
        return "security_hub"
    return str(raw.get("SourceDetector") or "security_hub").lower()


def _infer_service_name(
    resource_id: str | None,
    resource_type: str | None,
    title: str,
    desc: str,
) -> str | None:
    combined = f"{resource_id or ''} {title} {desc}".lower()
    for known in ("payout-service", "checkout-alb", "internal-reports"):
        if known in combined:
            return known
    if resource_id and resource_type not in {"AwsIamAccessKey", "AwsIamUser"}:
        if "/" in resource_id:
            return resource_id.rsplit("/", 1)[-1]
        if ":" in resource_id:
            return resource_id.rsplit(":", 1)[-1]
    return None


def _extract_asff_findings_list(payload: dict[str, Any]) -> list[dict[str, Any]]:
    if isinstance(payload.get("findings"), list):
        return [item for item in payload["findings"] if isinstance(item, dict)]
    detail = payload.get("detail")
    if isinstance(detail, dict) and isinstance(detail.get("findings"), list):
        return [item for item in detail["findings"] if isinstance(item, dict)]
    if "Id" in payload or "Title" in payload or "ProductArn" in payload:
        return [payload]
    raise ValueError("Payload is not a valid ASFF finding object or Security Hub findings batch.")


def ingest_asff_payload(
    db: Session,
    *,
    payload: dict[str, Any],
    is_simulated: bool = False,
) -> list[SecurityFinding]:
    """Normalize and persist one or more AWS Security Hub ASFF findings."""
    raw_findings = _extract_asff_findings_list(payload)
    saved: list[SecurityFinding] = []

    for item in raw_findings:
        product_arn = str(item.get("ProductArn") or "")
        detector = _detect_source_detector(product_arn, item)
        sev = item.get("Severity") if isinstance(item.get("Severity"), dict) else {}
        sev_label = str(sev.get("Label") or "MEDIUM").upper()
        sev_score = sev.get("Normalized")

        types = item.get("Types") if isinstance(item.get("Types"), list) else []
        rule_or_type = str(types[0]) if types else str(item.get("GeneratorId") or item.get("Title") or "asff_finding")
        title = str(item.get("Title") or rule_or_type)[:255]
        desc = str(item.get("Description") or "")

        resources = item.get("Resources") if isinstance(item.get("Resources"), list) else []
        first_res = resources[0] if resources and isinstance(resources[0], dict) else {}
        res_type = first_res.get("Type")
        res_id = first_res.get("Id")
        res_region = first_res.get("Region")
        res_details = first_res.get("Details") if isinstance(first_res.get("Details"), dict) else {}

        iam_key = res_details.get("AwsIamAccessKey") if isinstance(res_details.get("AwsIamAccessKey"), dict) else {}
        product_fields = item.get("ProductFields") if isinstance(item.get("ProductFields"), dict) else {}
        action = item.get("Action") if isinstance(item.get("Action"), dict) else {}
        net_action = (
            action.get("NetworkConnectionAction")
            if isinstance(action.get("NetworkConnectionAction"), dict)
            else {}
        )
        api_action = (
            action.get("AwsApiCallAction") if isinstance(action.get("AwsApiCallAction"), dict) else {}
        )
        remote_ip_obj = (
            net_action.get("RemoteIpDetails")
            or api_action.get("RemoteIpDetails")
            or {}
        )

        source_ip = (
            product_fields.get("source_ip")
            or product_fields.get("SourceIp")
            or (remote_ip_obj.get("IpAddressV4") if isinstance(remote_ip_obj, dict) else None)
        )
        if not source_ip:
            ip_match = _IP_IN_TEXT_RE.search(f"{title} {desc}")
            source_ip = ip_match.group(0) if ip_match else None

        access_key_id = iam_key.get("AccessKeyId") or product_fields.get("access_key_id")
        if not access_key_id:
            ak_match = _AKIA_RE.search(f"{title} {desc}")
            access_key_id = ak_match.group(1) if ak_match else None

        actor = iam_key.get("UserName") or product_fields.get("actor")
        service_name = product_fields.get("service_name") or _infer_service_name(res_id, res_type, title, desc)

        finding = SecurityFinding(
            finding_uid=f"fnd-{uuid.uuid4().hex[:10]}",
            external_finding_id=str(item.get("Id") or f"asff-{uuid.uuid4().hex[:8]}"),
            source_detector=detector,
            ingest_channel="simulator" if is_simulated else "asff",
            rule_or_type=rule_or_type[:200],
            raw_severity_label=sev_label,
            raw_severity_score=int(sev_score) if isinstance(sev_score, (int, float)) else None,
            title=title,
            description=desc,
            account_id=str(item.get("AwsAccountId")) if item.get("AwsAccountId") else None,
            region=str(res_region) if res_region else None,
            resource_type=str(res_type) if res_type else None,
            resource_id=str(res_id) if res_id else None,
            service_name=str(service_name) if service_name else None,
            source_ip=str(source_ip) if source_ip else None,
            actor=str(actor) if actor else None,
            access_key_id=str(access_key_id) if access_key_id else None,
            is_simulated=is_simulated,
            triage_status="pending",
            observed_at=_parse_iso(item.get("LastObservedAt") or item.get("CreatedAt")),
            raw_payload_json=json.dumps(item, ensure_ascii=False, default=str),
        )
        db.add(finding)
        saved.append(finding)

    db.commit()
    for row in saved:
        db.refresh(row)
    return saved


def ingest_eventbridge_event(db: Session, payload: EventBridgeFindingInput) -> SecurityFinding:
    """Normalize and persist a custom EventBridge security rule trigger."""
    service_name = payload.service_name or _infer_service_name(
        payload.resource_id, payload.resource_type, payload.title or payload.rule_name, payload.summary
    )
    finding = SecurityFinding(
        finding_uid=f"fnd-{uuid.uuid4().hex[:10]}",
        external_finding_id=f"eb-{payload.rule_name}-{uuid.uuid4().hex[:8]}",
        source_detector="eventbridge",
        ingest_channel="simulator" if payload.is_simulated else "eventbridge",
        rule_or_type=payload.rule_name,
        raw_severity_label=payload.severity_label.upper(),
        raw_severity_score=None,
        title=(payload.title or payload.rule_name.replace("_", " ").title())[:255],
        description=payload.summary,
        account_id=payload.account_id,
        region=payload.region,
        resource_type=payload.resource_type,
        resource_id=payload.resource_id,
        service_name=service_name,
        source_ip=payload.source_ip,
        actor=payload.actor,
        access_key_id=payload.access_key_id,
        is_simulated=payload.is_simulated,
        triage_status="pending",
        observed_at=payload.timestamp or datetime.now(timezone.utc),
        raw_payload_json=json.dumps(payload.model_dump(mode="json"), ensure_ascii=False),
    )
    db.add(finding)
    db.commit()
    db.refresh(finding)
    return finding


def list_findings(db: Session, limit: int = 100) -> list[SecurityFinding]:
    return list(
        db.scalars(select(SecurityFinding).order_by(SecurityFinding.created_at.desc(), SecurityFinding.id.desc()).limit(limit)).all()
    )


def get_finding_by_uid(db: Session, finding_uid: str) -> SecurityFinding | None:
    return db.scalar(select(SecurityFinding).where(SecurityFinding.finding_uid == finding_uid))
