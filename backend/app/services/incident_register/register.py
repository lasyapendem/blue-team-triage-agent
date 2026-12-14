"""Immutable append-only SHA-256 hash-chained Incident Register with S3 WORM adapter."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
from typing import Any
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.actions import IncidentRegisterEntry
from app.models.finding import SecurityFinding

logger = logging.getLogger(__name__)


def _compute_record_hash(canonical_json: str, prev_hash: str) -> str:
    payload = f"{prev_hash}|{canonical_json}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _try_upload_s3_worm(incident_uid: str, canonical_bytes: bytes) -> tuple[bool, str | None]:
    """Upload immutable evidence bundle to S3 Object Lock (WORM) if configured."""
    settings = get_settings()
    if not settings.s3_worm_bucket_name:
        return False, None
    try:
        import boto3

        s3 = boto3.client("s3", region_name=settings.aws_region)
        key = f"incident-register/{datetime.now(timezone.utc).strftime('%Y/%m/%d')}/{incident_uid}.json"
        retain_until = datetime.now(timezone.utc) + timedelta(days=settings.s3_worm_retention_days)
        s3.put_object(
            Bucket=settings.s3_worm_bucket_name,
            Key=key,
            Body=canonical_bytes,
            ContentType="application/json",
            ObjectLockMode="COMPLIANCE",
            ObjectLockRetainUntilDate=retain_until,
        )
        return True, f"s3://{settings.s3_worm_bucket_name}/{key}"
    except Exception as exc:
        logger.warning("S3 WORM upload skipped/failed (%s); local hash-chained evidence preserved.", exc)
        return False, None


def append_register_entry(
    db: Session,
    *,
    finding: SecurityFinding,
    event_kind: str,
    severity_score: str,
    summary: str,
    evidence_payload: dict[str, Any],
) -> IncidentRegisterEntry:
    """Append a tamper-evident SHA-256 chained audit record to the Incident Register."""
    settings = get_settings()
    last_entry = db.scalar(select(IncidentRegisterEntry).order_by(IncidentRegisterEntry.id.desc()).limit(1))
    prev_hash = last_entry.record_hash if last_entry else "GENESIS"

    incident_uid = f"BT-INC-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
    canonical_obj = {
        "incident_uid": incident_uid,
        "finding_uid": finding.finding_uid,
        "external_finding_id": finding.external_finding_id,
        "event_kind": event_kind,
        "severity_score": severity_score,
        "source_detector": finding.source_detector,
        "summary": summary,
        "evidence": evidence_payload,
    }
    canonical_json = json.dumps(canonical_obj, sort_keys=True, ensure_ascii=False, default=str)
    record_hash = _compute_record_hash(canonical_json, prev_hash)

    export_dir = settings.resolve_path(settings.incident_register_export_dir)
    export_dir.mkdir(parents=True, exist_ok=True)
    local_file = export_dir / f"{incident_uid}.json"
    wrapped_export = json.dumps(
        {"prev_hash": prev_hash, "record_hash": record_hash, "record": canonical_obj},
        indent=2,
        ensure_ascii=False,
    ).encode("utf-8")
    local_file.write_bytes(wrapped_export)

    worm_uploaded, s3_uri = _try_upload_s3_worm(incident_uid, wrapped_export)

    entry = IncidentRegisterEntry(
        incident_uid=incident_uid,
        finding_id=finding.id,
        event_kind=event_kind,
        severity_score=severity_score,
        source_detector=finding.source_detector,
        summary=summary,
        canonical_payload_json=canonical_json,
        prev_hash=prev_hash,
        record_hash=record_hash,
        worm_exported=worm_uploaded,
        worm_uri=s3_uri or str(local_file),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def list_register_entries(db: Session, limit: int = 100) -> list[IncidentRegisterEntry]:
    return list(
        db.scalars(
            select(IncidentRegisterEntry)
            .order_by(IncidentRegisterEntry.id.desc())
            .limit(limit)
        ).all()
    )


def verify_register_chain(db: Session) -> dict[str, Any]:
    """Recompute SHA-256 hash links from GENESIS to verify audit log integrity."""
    entries = list(db.scalars(select(IncidentRegisterEntry).order_by(IncidentRegisterEntry.id.asc())).all())
    expected_prev = "GENESIS"
    for entry in entries:
        expected_hash = _compute_record_hash(entry.canonical_payload_json, expected_prev)
        if entry.prev_hash != expected_prev or entry.record_hash != expected_hash:
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_incident_uid": entry.incident_uid,
            }
        expected_prev = entry.record_hash

    return {
        "valid": True,
        "total_entries": len(entries),
        "broken_incident_uid": None,
    }
