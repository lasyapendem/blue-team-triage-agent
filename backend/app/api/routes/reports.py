"""Authenticated compliance and incident investigation report downloads (PDF & Markdown)."""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.session import get_db
from app.models.auth import UserAccount
from app.services.reporting import (
    build_compliance_report_context,
    build_finding_report_context,
    render_compliance_markdown,
    render_compliance_pdf,
    render_finding_markdown,
    render_finding_pdf,
)

router = APIRouter(prefix="/reports", tags=["Compliance Reports"])


@router.get("/finding/{finding_uid}")
def export_finding_report(
    finding_uid: str,
    format: Literal["pdf", "md"] = Query(default="pdf"),
    _user: UserAccount = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    """Download an incident investigation & evidence report in PDF or Markdown format."""
    try:
        ctx = build_finding_report_context(db, finding_uid)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    safe_uid = finding_uid.replace("/", "_")
    if format == "md":
        content = render_finding_markdown(ctx).encode("utf-8")
        return Response(
            content=content,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{safe_uid}-report.md"'},
        )

    pdf_bytes = render_finding_pdf(ctx)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{safe_uid}-report.pdf"'},
    )


@router.get("/compliance")
def export_compliance_report(
    format: Literal["pdf", "md"] = Query(default="pdf"),
    limit: int = Query(default=100, ge=1, le=500),
    _user: UserAccount = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    """Download a full PCI DSS / Incident Register WORM compliance audit report."""
    ctx = build_compliance_report_context(db, limit=limit)
    if format == "md":
        content = render_compliance_markdown(ctx).encode("utf-8")
        return Response(
            content=content,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="blue-team-compliance-audit.md"'},
        )

    pdf_bytes = render_compliance_pdf(ctx)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="blue-team-compliance-audit.pdf"'},
    )
