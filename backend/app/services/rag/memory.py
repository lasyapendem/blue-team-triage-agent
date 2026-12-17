"""Local semantic RAG memory backed by ChromaDB and all-MiniLM-L6-v2 embeddings."""

import logging
from pathlib import Path
import threading
from typing import Any
import uuid

from app.core.config import get_settings
from app.models.actions import BreakGlassAction
from app.models.finding import SecurityFinding, TriageResult
from app.schemas.rag import RagMatchRead, RagMemoryItemCreate

logger = logging.getLogger(__name__)

COLLECTION_NAME = "blue_team_incident_memory"

_MODEL_LOCK = threading.Lock()
_CHROMA_LOCK = threading.Lock()
_EMBEDDERS: dict[str, Any] = {}
_COLLECTIONS: dict[str, Any] = {}

HISTORICAL_RUNBOOKS: list[dict[str, Any]] = [
    {
        "doc_id": "HIST-BT-001",
        "title": "Compromised Bitbucket CI/CD Deploy Key Used Outside Pipeline Window",
        "severity_score": "P1",
        "matched_rule": "deploy_key_outside_pipeline",
        "service_name": "payout-service",
        "root_cause": "Long-lived IAM access key copied from Bitbucket runner logs and invoked ecs:UpdateService from an unrecognized external IP.",
        "verified_fix": "Execute Break-Glass disable_key immediately, audit CloudTrail events for the last 24h, and rotate deployment credentials to short-lived OIDC IAM roles.",
        "source_kind": "historical_runbook",
        "verified": True,
    },
    {
        "doc_id": "HIST-BT-002",
        "title": "Unplanned AWS Management Console Root Login Without Break-Glass Ticket",
        "severity_score": "P1",
        "matched_rule": "root_login",
        "service_name": "aws-account-root",
        "root_cause": "Root user credentials bypassed SSO/IAM Identity Center login, creating high blast-radius account takeover exposure even from known corporate ranges.",
        "verified_fix": "Contact account owner via Twilio/PagerDuty immediately, verify hardware MFA token custody, inspect IAM role/policy changes in CloudTrail, and lock console access behind SCP.",
        "source_kind": "historical_runbook",
        "verified": True,
    },
    {
        "doc_id": "HIST-BT-003",
        "title": "High-Velocity Payout API Abuse & WAF Rate-Limit Breach",
        "severity_score": "P1",
        "matched_rule": "waf_attack_payouts",
        "service_name": "payout-service",
        "root_cause": "Distributed botnet hammered PCI-scoped checkout and payout endpoints with credential-stuffing and replay traffic.",
        "verified_fix": "Trigger pause_payouts or waf_block_all Break-Glass playbook, attach WAF geographic/rate rule, and verify idempotency ledger integrity before re-enabling payouts.",
        "source_kind": "historical_runbook",
        "verified": True,
    },
    {
        "doc_id": "HIST-BT-004",
        "title": "GuardDuty ECS Fargate Runtime Reverse-Shell C2 Beaconing",
        "severity_score": "P1",
        "matched_rule": "guardduty_runtime_critical",
        "service_name": "payout-service",
        "root_cause": "Compromised dependency spawned an unexpected outbound shell socket from inside a production Fargate container task.",
        "verified_fix": "Run Break-Glass scale_to_0 to terminate active tasks, capture CloudWatch/VPC flow logs for forensics, revoke task role tokens, and deploy cleanly rebuilt image.",
        "source_kind": "historical_runbook",
        "verified": True,
    },
    {
        "doc_id": "HIST-BT-005",
        "title": "Amazon Inspector Critical Container CVE (OpenSSL / OS Package)",
        "severity_score": "P2",
        "matched_rule": "inspector_critical_cve",
        "service_name": "payout-service",
        "root_cause": "Container base image in Amazon ECR carried an unpatched critical OpenSSL vulnerability flagged during continuous scanning.",
        "verified_fix": "Update pinned base image in Dockerfile, run Bitbucket pipeline rebuild during approved release window, and confirm Inspector finding transitions to Closed.",
        "source_kind": "historical_runbook",
        "verified": True,
    },
]


def _get_embedder(model_name: str) -> Any:
    with _MODEL_LOCK:
        if model_name in _EMBEDDERS:
            return _EMBEDDERS[model_name]
        from sentence_transformers import SentenceTransformer

        try:
            embedder = SentenceTransformer(model_name, local_files_only=True)
        except Exception:
            embedder = SentenceTransformer(model_name)
        _EMBEDDERS[model_name] = embedder
        return embedder


def _embed_texts(texts: list[str]) -> list[list[float]]:
    settings = get_settings()
    model = _get_embedder(settings.embedding_model_name)
    vectors = model.encode(texts, normalize_embeddings=True)
    return [vec.tolist() if hasattr(vec, "tolist") else list(vec) for vec in vectors]


def _get_collection() -> Any:
    settings = get_settings()
    persist_dir: Path = settings.resolve_path(settings.chroma_persist_dir)
    persist_dir.mkdir(parents=True, exist_ok=True)
    key = str(persist_dir)

    with _CHROMA_LOCK:
        if key in _COLLECTIONS:
            return _COLLECTIONS[key]
        import chromadb
        from chromadb.config import Settings as ChromaSettings

        client = chromadb.PersistentClient(
            path=key,
            settings=ChromaSettings(anonymized_telemetry=False),
        )
        collection = client.get_or_create_collection(
            name=COLLECTION_NAME,
            metadata={"hnsw:space": "cosine"},
        )
        _COLLECTIONS[key] = collection
        return collection


def _build_document_text(
    *,
    title: str,
    matched_rule: str,
    service_name: str,
    root_cause: str,
    verified_fix: str,
) -> str:
    return (
        f"Title: {title}\n"
        f"Rule: {matched_rule}\n"
        f"Service: {service_name}\n"
        f"Root Cause: {root_cause}\n"
        f"Verified Fix: {verified_fix}"
    )


def upsert_memory_document(
    *,
    doc_id: str,
    title: str,
    severity_score: str,
    matched_rule: str,
    service_name: str,
    root_cause: str,
    verified_fix: str,
    source_kind: str,
    verified: bool,
    finding_uid: str | None = None,
) -> RagMatchRead:
    """Embed text using all-MiniLM-L6-v2 and upsert into local ChromaDB collection."""
    collection = _get_collection()
    doc_text = _build_document_text(
        title=title,
        matched_rule=matched_rule,
        service_name=service_name,
        root_cause=root_cause,
        verified_fix=verified_fix,
    )
    embeddings = _embed_texts([doc_text])
    metadata = {
        "title": title[:200],
        "severity_score": severity_score,
        "matched_rule": matched_rule[:120],
        "service_name": (service_name or "cloud-service")[:120],
        "root_cause": root_cause[:800],
        "verified_fix": verified_fix[:800],
        "source_kind": source_kind,
        "verified": bool(verified),
        "finding_uid": finding_uid or "",
    }
    collection.upsert(
        ids=[doc_id],
        documents=[doc_text],
        embeddings=embeddings,
        metadatas=[metadata],
    )
    return RagMatchRead(
        doc_id=doc_id,
        title=metadata["title"],
        severity_score=severity_score,
        matched_rule=metadata["matched_rule"],
        service_name=metadata["service_name"],
        root_cause=metadata["root_cause"],
        verified_fix=metadata["verified_fix"],
        source_kind=source_kind,
        similarity_score=1.0,
        finding_uid=finding_uid,
        verified=bool(verified),
    )


def seed_historical_playbooks(only_if_empty: bool = False) -> int:
    """Seed verified Blue Team historical runbooks into ChromaDB."""
    collection = _get_collection()
    if only_if_empty and collection.count() > 0:
        return 0

    added = 0
    for item in HISTORICAL_RUNBOOKS:
        upsert_memory_document(**item)
        added += 1
    return added


def create_custom_memory_entry(payload: RagMemoryItemCreate) -> RagMatchRead:
    doc_id = (payload.doc_id or f"KB-{uuid.uuid4().hex[:8]}").strip()
    return upsert_memory_document(
        doc_id=doc_id,
        title=payload.title.strip(),
        severity_score=payload.severity_score,
        matched_rule=payload.matched_rule.strip(),
        service_name=(payload.service_name or "cloud-service").strip(),
        root_cause=payload.root_cause.strip(),
        verified_fix=payload.verified_fix.strip(),
        source_kind=payload.source_kind.strip(),
        verified=True,
    )


def index_triaged_finding(finding: SecurityFinding, triage: TriageResult, next_steps: list[str]) -> None:
    """Automatically index a newly triaged finding into RAG memory for future recall."""
    seed_historical_playbooks(only_if_empty=True)
    fix_text = "; ".join(next_steps[:3]) if next_steps else triage.scoring_reason
    upsert_memory_document(
        doc_id=f"fnd:{finding.finding_uid}",
        title=finding.title,
        severity_score=triage.severity_score,
        matched_rule=triage.matched_rule,
        service_name=finding.service_name or "cloud-service",
        root_cause=triage.plain_english_summary or finding.description or triage.scoring_reason,
        verified_fix=fix_text,
        source_kind="resolved_finding",
        verified=False,
        finding_uid=finding.finding_uid,
    )


def index_break_glass_resolution(finding: SecurityFinding, action: BreakGlassAction) -> None:
    """Upgrade a finding's RAG memory record once human-approved containment runs."""
    seed_historical_playbooks(only_if_empty=True)
    sev = finding.triage_result.severity_score if finding.triage_result else "P1"
    rule = finding.triage_result.matched_rule if finding.triage_result else finding.rule_or_type
    upsert_memory_document(
        doc_id=f"fnd:{finding.finding_uid}",
        title=finding.title,
        severity_score=sev,
        matched_rule=rule,
        service_name=finding.service_name or "cloud-service",
        root_cause=f"{finding.description or finding.title} (Approved reason: {action.approval_reason})",
        verified_fix=f"Executed Break-Glass '{action.playbook_id}' ({action.execution_mode}/{action.status}) by {action.approved_by}. {action.outcome_detail}",
        source_kind="break_glass_resolved",
        verified=True,
        finding_uid=finding.finding_uid,
    )


def search_memory(
    query: str,
    *,
    top_k: int = 3,
    exclude_finding_uid: str | None = None,
) -> list[RagMatchRead]:
    """Retrieve semantically closest past incidents/runbooks from local ChromaDB."""
    seed_historical_playbooks(only_if_empty=True)
    collection = _get_collection()
    total = collection.count()
    if total == 0:
        return []

    fetch_n = min(total, top_k + 3)
    query_vec = _embed_texts([query])
    results = collection.query(
        query_embeddings=query_vec,
        n_results=fetch_n,
        include=["metadatas", "distances"],
    )
    ids_row = (results.get("ids") or [[]])[0]
    metas_row = (results.get("metadatas") or [[]])[0]
    dists_row = (results.get("distances") or [[]])[0]

    matches: list[RagMatchRead] = []
    for doc_id, meta, dist in zip(ids_row, metas_row, dists_row):
        if not isinstance(meta, dict):
            continue
        f_uid = meta.get("finding_uid") or None
        if exclude_finding_uid and (f_uid == exclude_finding_uid or doc_id == f"fnd:{exclude_finding_uid}"):
            continue
        similarity = round(max(0.0, min(1.0, 1.0 - float(dist))), 4)
        matches.append(
            RagMatchRead(
                doc_id=str(doc_id),
                title=str(meta.get("title") or doc_id),
                severity_score=str(meta.get("severity_score") or "P2"),
                matched_rule=str(meta.get("matched_rule") or "unknown"),
                service_name=str(meta.get("service_name") or "cloud-service"),
                root_cause=str(meta.get("root_cause") or ""),
                verified_fix=str(meta.get("verified_fix") or ""),
                source_kind=str(meta.get("source_kind") or "historical_runbook"),
                similarity_score=similarity,
                finding_uid=f_uid,
                verified=bool(meta.get("verified", True)),
            )
        )
        if len(matches) >= top_k:
            break
    return matches


def query_similar_incidents_for_finding(finding: SecurityFinding, *, top_k: int = 3) -> list[RagMatchRead]:
    """Query historical RAG matches relevant to a specific finding, excluding itself."""
    rule = finding.triage_result.matched_rule if finding.triage_result else finding.rule_or_type
    summary = finding.triage_result.plain_english_summary if finding.triage_result else finding.description
    query_text = f"{finding.title}. Rule={rule}. Service={finding.service_name or 'cloud'}. {summary}"
    return search_memory(query_text, top_k=top_k, exclude_finding_uid=finding.finding_uid)


def get_rag_status() -> dict[str, Any]:
    """Return non-sensitive ChromaDB + embedding runtime status."""
    settings = get_settings()
    try:
        collection = _get_collection()
        return {
            "enabled": True,
            "backend": "ChromaDB Persistent",
            "embedding_model": settings.embedding_model_name,
            "indexed_documents": int(collection.count()),
        }
    except Exception as exc:
        logger.warning("RAG status probe degraded: %s", exc)
        return {
            "enabled": False,
            "backend": "Unavailable",
            "embedding_model": settings.embedding_model_name,
            "indexed_documents": 0,
        }
