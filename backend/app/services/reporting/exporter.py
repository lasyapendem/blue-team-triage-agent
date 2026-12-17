"""Markdown and ReportLab PDF exporters for forensic incident & PCI compliance reports."""

from datetime import datetime, timezone
import html
from io import BytesIO
import json
import logging
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.config import get_settings
from app.database.session import detect_database_backend
from app.models.actions import AlertDelivery, BreakGlassAction, IncidentRegisterEntry
from app.models.finding import SecurityFinding
from app.services.incident_register import verify_register_chain
from app.services.rag import query_similar_incidents_for_finding

logger = logging.getLogger(__name__)


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else "n/a"))


def _pdf_styles():
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "BlueTeamTitle",
        parent=styles["Heading1"],
        fontSize=16,
        leading=20,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "BlueTeamSubtitle",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#475569"),
        spaceAfter=10,
    )
    h2_style = ParagraphStyle(
        "BlueTeamH2",
        parent=styles["Heading2"],
        fontSize=11.5,
        leading=15,
        textColor=colors.HexColor("#1e293b"),
        spaceBefore=10,
        spaceAfter=5,
    )
    body_style = ParagraphStyle(
        "BlueTeamBody",
        parent=styles["Normal"],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#1e293b"),
        spaceAfter=4,
    )
    cell_style = ParagraphStyle(
        "BlueTeamCell",
        parent=styles["Normal"],
        fontSize=7.8,
        leading=10.5,
        textColor=colors.HexColor("#1e293b"),
    )
    return {
        "title": title_style,
        "subtitle": subtitle_style,
        "h2": h2_style,
        "body": body_style,
        "cell": cell_style,
    }


def _styled_table(rows: list[list[Any]], col_widths: list[float]) -> Table:
    tbl = Table(rows, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return tbl


def build_finding_report_context(db: Session, finding_uid: str) -> dict[str, Any]:
    finding = db.scalar(
        select(SecurityFinding)
        .options(selectinload(SecurityFinding.triage_result))
        .where(SecurityFinding.finding_uid == finding_uid)
    )
    if not finding:
        raise ValueError(f"Finding '{finding_uid}' not found.")

    alerts = list(
        db.scalars(
            select(AlertDelivery).where(AlertDelivery.finding_id == finding.id).order_by(AlertDelivery.id.desc())
        ).all()
    )
    actions = list(
        db.scalars(
            select(BreakGlassAction)
            .where(BreakGlassAction.finding_id == finding.id)
            .order_by(BreakGlassAction.id.desc())
        ).all()
    )
    register_entries = list(
        db.scalars(
            select(IncidentRegisterEntry)
            .where(IncidentRegisterEntry.finding_id == finding.id)
            .order_by(IncidentRegisterEntry.id.desc())
        ).all()
    )

    try:
        rag_matches = query_similar_incidents_for_finding(finding, top_k=3)
    except Exception as exc:
        logger.warning("RAG lookup skipped during report generation for %s: %s", finding_uid, exc)
        rag_matches = []

    tr = finding.triage_result
    next_steps = json.loads(tr.recommended_next_steps_json) if tr else []
    enrichment = json.loads(tr.enrichment_json) if tr else {}

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "finding": finding,
        "triage": tr,
        "next_steps": next_steps,
        "enrichment": enrichment,
        "alerts": alerts,
        "actions": actions,
        "register_entries": register_entries,
        "rag_matches": rag_matches,
    }


def render_finding_markdown(ctx: dict[str, Any]) -> str:
    f: SecurityFinding = ctx["finding"]
    tr = ctx["triage"]
    lines = [
        f"# Blue Team Incident Investigation Report — `{f.finding_uid}`",
        "",
        f"- **Generated (UTC):** `{ctx['generated_at']}`",
        f"- **Title:** {f.title}",
        f"- **Severity:** `{tr.severity_score if tr else 'PENDING'}`",
        f"- **Rule Matched:** `{tr.matched_rule if tr else f.rule_or_type}`",
        f"- **Source Detector / Channel:** `{f.source_detector}` / `{f.ingest_channel}`",
        f"- **Service / Resource:** `{f.service_name or 'unknown'}` (`{f.resource_id or 'n/a'}`)",
        f"- **Source IP / Actor / Key:** `{f.source_ip or 'n/a'}` / `{f.actor or 'n/a'}` / `{f.access_key_id or 'n/a'}`",
        f"- **PCI DSS Protected:** `{'YES' if (tr and tr.is_pci_scope) else 'NO'}`",
        "",
        "## Context Enrichment & Scoring Rationale",
        f"- **IP Status:** `{tr.ip_status if tr else 'n/a'}`",
        f"- **Bitbucket Deploy Status:** `{tr.deploy_status if tr else 'n/a'}`",
        f"- **Scoring Reason:** {tr.scoring_reason if tr else 'Pending deterministic scoring.'}",
        "",
        "## Plain-English Incident Briefing",
        f"*Source Mode:* `{tr.generation_mode if tr else 'none'}` (`{tr.model_name if tr else 'n/a'}`)",
        "",
        tr.plain_english_summary if tr else f.description,
        "",
        "### Recommended Next Steps",
    ]
    if ctx["next_steps"]:
        for idx, step in enumerate(ctx["next_steps"], 1):
            lines.append(f"{idx}. {step}")
    else:
        lines.append("1. Run deterministic triage to synthesize next steps.")

    lines.extend(["", "## Similar Historical Incidents & Runbooks (RAG)"])
    if ctx["rag_matches"]:
        for m in ctx["rag_matches"]:
            lines.append(
                f"- **`{m.doc_id}` ({round(m.similarity_score * 100)}% match · {m.severity_score})**: {m.title} — *Fix:* {m.verified_fix}"
            )
    else:
        lines.append("- No historical matches indexed yet.")

    lines.extend(["", "## Alerting & Break-Glass Audit Trail"])
    if ctx["alerts"]:
        for a in ctx["alerts"]:
            lines.append(f"- Alert `#{a.id}`: `{a.channel}` -> `{a.recipient}` | **{a.status}** | {a.provider_response or ''}")
    else:
        lines.append("- No phone/PagerDuty pages triggered (quiet / P3 noise filtered or pending).")

    if ctx["actions"]:
        for act in ctx["actions"]:
            lines.append(
                f"- Break-Glass `{act.action_uid}`: `{act.playbook_id}` on `{act.target_resource}` | Approved by **{act.approved_by}** ({act.execution_mode}/{act.status}) — {act.approval_reason}"
            )

    lines.extend(["", "## Immutable Incident Register Chain Proof"])
    for reg in ctx["register_entries"]:
        lines.append(
            f"- `{reg.incident_uid}` (`{reg.event_kind}`) | `prev_hash={reg.prev_hash[:16]}...` -> `record_hash={reg.record_hash[:16]}...`"
        )
    return "\n".join(lines) + "\n"


def render_finding_pdf(ctx: dict[str, Any]) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
    )
    st = _pdf_styles()
    f: SecurityFinding = ctx["finding"]
    tr = ctx["triage"]
    c = st["cell"]

    story: list[Any] = [
        Paragraph(f"Blue Team Incident Investigation Report: {_esc(f.finding_uid)}", st["title"]),
        Paragraph(f"Generated UTC: {_esc(ctx['generated_at'])} · {_esc(f.title)}", st["subtitle"]),
    ]

    meta_rows = [
        ["Field", "Value", "Field", "Value"],
        [
            "Severity / Rule",
            Paragraph(f"{_esc(tr.severity_score if tr else 'PENDING')} · {_esc(tr.matched_rule if tr else f.rule_or_type)}", c),
            "Detector / Channel",
            Paragraph(f"{_esc(f.source_detector)} / {_esc(f.ingest_channel)}", c),
        ],
        [
            "Service",
            Paragraph(_esc(f.service_name or "unknown"), c),
            "PCI Scope",
            Paragraph("YES" if (tr and tr.is_pci_scope) else "NO", c),
        ],
        [
            "Source IP / Actor",
            Paragraph(f"{_esc(f.source_ip)} / {_esc(f.actor)}", c),
            "IP / Deploy Status",
            Paragraph(f"{_esc(tr.ip_status if tr else 'n/a')} · {_esc(tr.deploy_status if tr else 'n/a')}", c),
        ],
        [
            "Resource ID",
            Paragraph(_esc(f.resource_id or "n/a"), c),
            "Access Key ID",
            Paragraph(_esc(f.access_key_id or "n/a"), c),
        ],
    ]
    story.append(_styled_table(meta_rows, [28 * mm, 61 * mm, 30 * mm, 59 * mm]))
    story.append(Spacer(1, 5 * mm))

    story.append(Paragraph("Plain-English Briefing & Deterministic Rationale", st["h2"]))
    story.append(Paragraph(f"<b>Scoring Rule Proof:</b> {_esc(tr.scoring_reason if tr else 'Pending')}", st["body"]))
    story.append(Paragraph(f"<b>Summary ({_esc(tr.model_name if tr else 'n/a')}):</b> {_esc(tr.plain_english_summary if tr else f.description)}", st["body"]))

    if ctx["next_steps"]:
        story.append(Paragraph("Recommended Next Steps", st["h2"]))
        for idx, step in enumerate(ctx["next_steps"], 1):
            story.append(Paragraph(f"{idx}. {_esc(step)}", st["body"]))

    if ctx["rag_matches"]:
        story.append(Paragraph("Similar Historical Incidents & Runbooks (RAG · all-MiniLM-L6-v2)", st["h2"]))
        rag_rows = [["Ref ID", "Sim", "Sev", "Historical Incident & Verified Fix"]]
        for m in ctx["rag_matches"]:
            rag_rows.append(
                [
                    Paragraph(_esc(m.doc_id), c),
                    Paragraph(f"{round(m.similarity_score * 100)}%", c),
                    Paragraph(_esc(m.severity_score), c),
                    Paragraph(f"<b>{_esc(m.title)}</b><br/>{_esc(m.verified_fix)}", c),
                ]
            )
        story.append(_styled_table(rag_rows, [28 * mm, 14 * mm, 12 * mm, 124 * mm]))

    if ctx["actions"]:
        story.append(Paragraph("Human-Approved Break-Glass Containment", st["h2"]))
        act_rows = [["Action UID", "Playbook", "Approved By", "Mode / Status", "Reason"]]
        for act in ctx["actions"]:
            act_rows.append(
                [
                    Paragraph(_esc(act.action_uid), c),
                    Paragraph(_esc(act.playbook_id), c),
                    Paragraph(_esc(act.approved_by), c),
                    Paragraph(f"{_esc(act.execution_mode)} / {_esc(act.status)}", c),
                    Paragraph(_esc(act.approval_reason), c),
                ]
            )
        story.append(_styled_table(act_rows, [32 * mm, 24 * mm, 38 * mm, 28 * mm, 56 * mm]))

    if ctx["register_entries"]:
        story.append(Paragraph("Immutable Incident Register SHA-256 Chain Proof", st["h2"]))
        reg_rows = [["Incident UID", "Kind", "Previous Hash", "Record Hash"]]
        for reg in ctx["register_entries"]:
            reg_rows.append(
                [
                    Paragraph(_esc(reg.incident_uid), c),
                    Paragraph(_esc(reg.event_kind), c),
                    Paragraph(_esc(reg.prev_hash), c),
                    Paragraph(_esc(reg.record_hash), c),
                ]
            )
        story.append(_styled_table(reg_rows, [38 * mm, 28 * mm, 56 * mm, 56 * mm]))

    doc.build(story)
    return buf.getvalue()


def build_compliance_report_context(db: Session, limit: int = 100) -> dict[str, Any]:
    settings = get_settings()
    verify = verify_register_chain(db)
    findings = list(
        db.scalars(select(SecurityFinding).options(selectinload(SecurityFinding.triage_result))).all()
    )
    p1 = sum(1 for f in findings if f.triage_result and f.triage_result.severity_score == "P1")
    p2 = sum(1 for f in findings if f.triage_result and f.triage_result.severity_score == "P2")
    p3 = sum(1 for f in findings if f.triage_result and f.triage_result.severity_score == "P3")
    total = len(findings)
    noise_pct = round((p3 / total) * 100) if total > 0 else 0

    entries = list(
        db.scalars(select(IncidentRegisterEntry).order_by(IncidentRegisterEntry.id.desc()).limit(limit)).all()
    )
    actions = list(db.scalars(select(BreakGlassAction).order_by(BreakGlassAction.id.desc()).limit(50)).all())

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "database_backend": detect_database_backend(settings.database_url),
        "verify": verify,
        "metrics": {"total": total, "p1": p1, "p2": p2, "p3": p3, "noise_pct": noise_pct},
        "entries": entries,
        "actions": actions,
    }


def render_compliance_markdown(ctx: dict[str, Any]) -> str:
    v = ctx["verify"]
    m = ctx["metrics"]
    lines = [
        "# Blue Team PCI & Security Audit Compliance Report",
        "",
        f"- **Generated (UTC):** `{ctx['generated_at']}`",
        f"- **Database Backend:** `{ctx['database_backend']}`",
        f"- **Hash-Chain Integrity:** `{'VALID' if v['valid'] else 'TAMPER DETECTED'}` ({v['total_entries']} entries verified)",
        f"- **Total Signals:** `{m['total']}` | **P1:** `{m['p1']}` | **P2:** `{m['p2']}` | **P3 Auto-Calmed:** `{m['p3']}` (**{m['noise_pct']}%** noise filtered)",
        "",
        "## Audited Break-Glass Emergency Approvals",
    ]
    if ctx["actions"]:
        for act in ctx["actions"]:
            lines.append(
                f"- `{act.action_uid}` | **{act.playbook_id}** -> `{act.target_resource}` | Approved by `{act.approved_by}` | `{act.execution_mode}/{act.status}` | {act.approval_reason}"
            )
    else:
        lines.append("- Zero Break-Glass emergency actions executed.")

    lines.extend(["", "## Immutable Incident Register Ledger (Most Recent First)"])
    for entry in ctx["entries"]:
        lines.append(
            f"- `{entry.incident_uid}` | `{entry.severity_score}` | `{entry.event_kind}` | {entry.summary} | `prev={entry.prev_hash[:12]}...` -> `hash={entry.record_hash[:12]}...`"
        )
    return "\n".join(lines) + "\n"


def render_compliance_pdf(ctx: dict[str, Any]) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=15 * mm,
    )
    st = _pdf_styles()
    c = st["cell"]
    v = ctx["verify"]
    m = ctx["metrics"]

    chain_label = "VALID — Zero Tampering Detected" if v["valid"] else f"TAMPER DETECTED at {v['broken_incident_uid']}"
    story: list[Any] = [
        Paragraph("Blue Team Security Compliance & WORM Audit Report", st["title"]),
        Paragraph(f"Generated UTC: {_esc(ctx['generated_at'])} · Storage: {_esc(ctx['database_backend']).upper()}", st["subtitle"]),
    ]

    summary_rows = [
        ["Audit Metric", "Value", "Audit Metric", "Value"],
        [
            "SHA-256 Chain Status",
            Paragraph(f"<b>{_esc(chain_label)}</b>", c),
            "Immutable Entries",
            Paragraph(str(v["total_entries"]), c),
        ],
        [
            "Total Triaged Signals",
            Paragraph(f"{m['total']} (P1: {m['p1']}, P2: {m['p2']}, P3: {m['p3']})", c),
            "Noise Filtered",
            Paragraph(f"{m['noise_pct']}% calmed to Slack digest", c),
        ],
    ]
    story.append(_styled_table(summary_rows, [36 * mm, 64 * mm, 32 * mm, 48 * mm]))
    story.append(Spacer(1, 4 * mm))

    story.append(Paragraph("Audited Break-Glass Emergency Actions", st["h2"]))
    if ctx["actions"]:
        act_rows = [["Action UID", "Playbook", "Approved By", "Mode / Status", "Target"]]
        for act in ctx["actions"]:
            act_rows.append(
                [
                    Paragraph(_esc(act.action_uid), c),
                    Paragraph(_esc(act.playbook_id), c),
                    Paragraph(_esc(act.approved_by), c),
                    Paragraph(f"{_esc(act.execution_mode)} / {_esc(act.status)}", c),
                    Paragraph(_esc(act.target_resource), c),
                ]
            )
        story.append(_styled_table(act_rows, [32 * mm, 24 * mm, 42 * mm, 28 * mm, 54 * mm]))
    else:
        story.append(Paragraph("No Break-Glass emergency actions recorded.", st["body"]))

    story.append(Paragraph("SHA-256 Hash-Chained Incident Register Ledger", st["h2"]))
    if ctx["entries"]:
        reg_rows = [["Incident UID", "Sev", "Type", "Summary", "SHA-256 Link"]]
        for e in ctx["entries"]:
            reg_rows.append(
                [
                    Paragraph(_esc(e.incident_uid), c),
                    Paragraph(_esc(e.severity_score), c),
                    Paragraph(_esc(e.event_kind), c),
                    Paragraph(_esc(e.summary[:220]), c),
                    Paragraph(f"prev: {_esc(e.prev_hash[:12])}...<br/>curr: {_esc(e.record_hash[:12])}...", c),
                ]
            )
        story.append(_styled_table(reg_rows, [34 * mm, 12 * mm, 26 * mm, 70 * mm, 38 * mm]))
    else:
        story.append(Paragraph("Incident Register has no entries yet.", st["body"]))

    doc.build(story)
    return buf.getvalue()
