from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session, joinedload

from app.core.dependencies import get_current_user
from app.database.connection import get_db
from app.models.analysis import Analysis
from app.models.project import Project
from app.models.report import Report
from app.models.user import User
from app.models.vulnerability import Vulnerability
from app.routes.analyses import get_owned_analysis
from app.schemas.report import ReportListResponse, ReportOut
from app.services.report_service import generate_analysis_pdf_report

router = APIRouter(tags=["Reports"])


def _serialize_report(report: Report, project: Optional[Project] = None) -> ReportOut:
    return ReportOut(
        id=report.id,
        analysis_id=report.analysis_id,
        project_id=project.id if project else None,
        project_name=project.name if project else None,
        file_path=report.file_path,
        format=report.format,
        generated_at=report.generated_at,
    )


@router.get("/reports", response_model=ReportListResponse)
def list_reports(
    analysis_id: Optional[int] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportListResponse:
    """List PDF security reports belonging to the authenticated user's projects."""
    query = (
        db.query(Report)
        .join(Analysis, Report.analysis_id == Analysis.id)
        .join(Project, Analysis.project_id == Project.id)
    )
    if current_user.role != "admin":
        query = query.filter(Project.owner_id == current_user.id)
    if analysis_id is not None:
        query = query.filter(Report.analysis_id == analysis_id)

    total = query.count()
    items = (
        query.order_by(Report.generated_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    a_ids = {r.analysis_id for r in items}
    analysis_to_project: dict[int, Project] = {}
    if a_ids:
        rows = (
            db.query(Analysis.id, Project)
            .join(Project, Analysis.project_id == Project.id)
            .filter(Analysis.id.in_(a_ids))
            .all()
        )
        analysis_to_project = {aid: proj for aid, proj in rows}

    return ReportListResponse(
        items=[_serialize_report(r, analysis_to_project.get(r.analysis_id)) for r in items],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post("/analyses/{analysis_id}/report", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
def create_analysis_report(
    analysis_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportOut:
    """Generate a PDF security report for a completed analysis."""
    analysis, project = get_owned_analysis(db, analysis_id, current_user)
    if analysis.status not in ("COMPLETED", "FAILED"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot generate a report while analysis is still pending or running.",
        )

    vulns = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.ai_suggestion))
        .filter(Vulnerability.analysis_id == analysis.id)
        .order_by(Vulnerability.id.asc())
        .all()
    )
    pdf_path = generate_analysis_pdf_report(project=project, analysis=analysis, vulnerabilities=vulns)

    report = Report(
        analysis_id=analysis.id,
        file_path=str(pdf_path),
        format="PDF",
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return _serialize_report(report, project)


@router.get("/reports/{report_id}/download")
def download_report(
    report_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Securely download a generated PDF security report after ownership verification."""
    report = db.query(Report).filter(Report.id == report_id).first()
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    _, project = get_owned_analysis(db, report.analysis_id, current_user)
    pdf_path = Path(report.file_path)
    if not pdf_path.exists() or not pdf_path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report file missing on storage.")

    safe_name = f"SecureCodeAI_{project.name.replace(' ', '_')}_Analysis_{report.analysis_id}.pdf"
    return FileResponse(
        path=str(pdf_path),
        media_type="application/pdf",
        filename=safe_name,
    )
