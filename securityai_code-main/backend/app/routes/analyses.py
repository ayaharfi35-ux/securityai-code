import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, UploadFile, status
from sqlalchemy import or_
from sqlalchemy.orm import Session, joinedload, sessionmaker

from app.core.dependencies import get_current_user
from app.database.connection import get_db
from app.models.analysis import Analysis
from app.models.project import Project
from app.models.user import User
from app.models.vulnerability import AISuggestion, Vulnerability
from app.routes.projects import _serialize_analysis, get_owned_project
from app.schemas.analysis import (
    AnalysisListResponse,
    AnalysisOut,
    AnalysisStartRequest,
    AnalysisStatusOut,
    ScannerAvailabilityOut,
)
from app.schemas.vulnerability import AISuggestionOut, VulnerabilityListResponse, VulnerabilityOut
from app.services.ai_service import generate_vulnerability_guidance
from app.services.report_service import compute_security_score
from app.services.scanner import SUPPORTED_SCANNERS, execute_security_scans, get_scanner_availability
from app.services.upload_service import cleanup_workspace, save_and_validate_upload

router = APIRouter(prefix="/analyses", tags=["Analyses"])


def get_owned_analysis(db: Session, analysis_id: int, current_user: User) -> tuple[Analysis, Project]:
    analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if analysis is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis not found.")
    project = get_owned_project(db, analysis.project_id, current_user)
    return analysis, project


def _run_analysis_job(analysis_id: int, bind, selected_scanners: list[str], auto_explain: bool) -> None:
    """Execute security scanners in isolation, normalize & store results, and clean temp workspace."""
    SessionFactory = sessionmaker(autocommit=False, autoflush=False, bind=bind)
    db = SessionFactory()
    workspace_path: Optional[str] = None
    try:
        analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
        if analysis is None:
            return
        workspace_path = analysis.upload_path
        source_dir = Path(workspace_path) / "source" if workspace_path else None
        if not source_dir or not source_dir.exists():
            analysis.status = "FAILED"
            analysis.error_message = "Uploaded source workspace is missing or already cleaned up."
            analysis.completed_at = datetime.now(timezone.utc)
            db.commit()
            return

        findings, scanner_status, overall_success, error_message = execute_security_scans(
            source_dir=source_dir,
            selected_scanners=selected_scanners,
        )

        # Clear any prior findings if re-run
        db.query(Vulnerability).filter(Vulnerability.analysis_id == analysis.id).delete()

        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        created_vulns: list[Vulnerability] = []
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
            vuln = Vulnerability(
                analysis_id=analysis.id,
                title=f.title[:255],
                description=f.description,
                severity=f.severity,
                vulnerability_type=f.vulnerability_type[:128],
                file_path=f.file_path[:500],
                line_number=f.line_number,
                cwe_id=f.cwe_id,
                scanner_name=f.scanner_name[:64],
                recommendation=f.recommendation,
                evidence=f.evidence,
            )
            db.add(vuln)
            created_vulns.append(vuln)

        db.flush()

        if auto_explain and overall_success:
            for vuln in created_vulns[:25]:
                ai_res = generate_vulnerability_guidance(vuln)
                suggestion = AISuggestion(
                    vulnerability_id=vuln.id,
                    explanation=ai_res.explanation,
                    impact=ai_res.impact,
                    root_cause=ai_res.root_cause,
                    suggested_fix=ai_res.suggested_fix,
                    secure_pattern=ai_res.secure_pattern,
                    priority=ai_res.priority,
                    is_fallback=ai_res.is_fallback,
                    disclaimer=ai_res.disclaimer,
                )
                db.add(suggestion)

        analysis.scanner_status = json.dumps(scanner_status)
        analysis.total_vulnerabilities = len(created_vulns)
        analysis.critical_count = counts["CRITICAL"]
        analysis.high_count = counts["HIGH"]
        analysis.medium_count = counts["MEDIUM"]
        analysis.low_count = counts["LOW"]
        analysis.info_count = counts["INFO"]
        analysis.error_message = error_message
        analysis.status = "COMPLETED" if overall_success else "FAILED"
        analysis.completed_at = datetime.now(timezone.utc)
        db.commit()
    except Exception as exc:
        db.rollback()
        analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
        if analysis is not None:
            analysis.status = "FAILED"
            analysis.error_message = f"Unexpected analysis pipeline error: {exc}"
            analysis.completed_at = datetime.now(timezone.utc)
            db.commit()
    finally:
        db.close()
        cleanup_workspace(workspace_path)


@router.get("/scanners", response_model=ScannerAvailabilityOut)
def list_scanners(current_user: User = Depends(get_current_user)) -> ScannerAvailabilityOut:
    """Inspect available security scanners on the server."""
    return ScannerAvailabilityOut(**get_scanner_availability())


@router.get("/dashboard")
def get_dashboard_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict:
    """Aggregate real security metrics across all projects owned by the authenticated user."""
    projects = db.query(Project).filter(Project.owner_id == current_user.id).all()
    project_map = {p.id: p for p in projects}
    project_ids = list(project_map.keys())

    if not project_ids:
        return {
            "total_projects": 0,
            "total_analyses": 0,
            "completed_analyses": 0,
            "total_vulnerabilities": 0,
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "info_count": 0,
            "security_score": 100.0,
            "security_score_formula": "max(0, 100 - min(100, critical*15 + high*8 + medium*3 + low*1 + info*0.25))",
            "severity_distribution": [
                {"severity": s, "count": 0} for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
            ],
            "recent_analyses": [],
            "recent_vulnerabilities": [],
        }

    analyses = (
        db.query(Analysis)
        .filter(Analysis.project_id.in_(project_ids))
        .order_by(Analysis.created_at.desc())
        .all()
    )
    completed = [a for a in analyses if a.status == "COMPLETED"]
    crit = sum(a.critical_count for a in completed)
    high = sum(a.high_count for a in completed)
    med = sum(a.medium_count for a in completed)
    low = sum(a.low_count for a in completed)
    info = sum(a.info_count for a in completed)
    total_vulns = sum(a.total_vulnerabilities for a in completed)

    score = compute_security_score(crit, high, med, low, info)

    analysis_ids = [a.id for a in analyses]
    recent_vulns = []
    if analysis_ids:
        vulns = (
            db.query(Vulnerability)
            .options(joinedload(Vulnerability.ai_suggestion))
            .filter(Vulnerability.analysis_id.in_(analysis_ids))
            .order_by(Vulnerability.created_at.desc())
            .limit(8)
            .all()
        )
        analysis_project_map = {a.id: project_map.get(a.project_id) for a in analyses}
        for v in vulns:
            proj = analysis_project_map.get(v.analysis_id)
            recent_vulns.append(
                VulnerabilityOut(
                    id=v.id,
                    analysis_id=v.analysis_id,
                    project_id=proj.id if proj else None,
                    project_name=proj.name if proj else None,
                    title=v.title,
                    description=v.description,
                    severity=v.severity,
                    vulnerability_type=v.vulnerability_type,
                    file_path=v.file_path,
                    line_number=v.line_number,
                    cwe_id=v.cwe_id,
                    scanner_name=v.scanner_name,
                    recommendation=v.recommendation,
                    evidence=v.evidence,
                    created_at=v.created_at,
                    ai_suggestion=AISuggestionOut.model_validate(v.ai_suggestion) if v.ai_suggestion else None,
                )
            )

    return {
        "total_projects": len(projects),
        "total_analyses": len(analyses),
        "completed_analyses": len(completed),
        "total_vulnerabilities": total_vulns,
        "critical_count": crit,
        "high_count": high,
        "medium_count": med,
        "low_count": low,
        "info_count": info,
        "security_score": score,
        "security_score_formula": "max(0, 100 - min(100, critical*15 + high*8 + medium*3 + low*1 + info*0.25))",
        "severity_distribution": [
            {"severity": "CRITICAL", "count": crit},
            {"severity": "HIGH", "count": high},
            {"severity": "MEDIUM", "count": med},
            {"severity": "LOW", "count": low},
            {"severity": "INFO", "count": info},
        ],
        "recent_analyses": [
            _serialize_analysis(a, project_map[a.project_id].name if a.project_id in project_map else None)
            for a in analyses[:6]
        ],
        "recent_vulnerabilities": recent_vulns,
    }


@router.post("/upload", response_model=AnalysisOut, status_code=status.HTTP_201_CREATED)
async def upload_source_code(
    project_id: int = Form(...),
    scan_type: str = Form(default="full"),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AnalysisOut:
    """Validate and safely extract source code or ZIP archive, creating a PENDING analysis."""
    project = get_owned_project(db, project_id, current_user)
    workspace_dir, clean_filename = await save_and_validate_upload(file)

    analysis = Analysis(
        project_id=project.id,
        status="PENDING",
        scan_type=scan_type.strip() or "full",
        source_filename=clean_filename,
        upload_path=str(workspace_dir),
        selected_scanners="bandit",
    )
    db.add(analysis)
    db.commit()
    db.refresh(analysis)
    return _serialize_analysis(analysis, project.name)


@router.post("/{analysis_id}/start", response_model=AnalysisOut)
def start_analysis(
    analysis_id: int,
    background_tasks: BackgroundTasks,
    payload: Optional[AnalysisStartRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AnalysisOut:
    """Start security scanners for an uploaded analysis job."""
    analysis, project = get_owned_analysis(db, analysis_id, current_user)
    if analysis.status == "RUNNING":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Analysis is already running.")
    if not analysis.upload_path or not Path(analysis.upload_path).exists():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No source artifact available for this analysis. Upload code again before scanning.",
        )

    requested_scanners = (payload.scanners if payload and payload.scanners else None) or ["bandit"]
    invalid = [s for s in requested_scanners if s.strip().lower() not in SUPPORTED_SCANNERS]
    if invalid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported scanner(s): {', '.join(invalid)}",
        )

    normalized_scanners = [s.strip().lower() for s in requested_scanners]
    analysis.status = "RUNNING"
    analysis.selected_scanners = ",".join(normalized_scanners)
    analysis.started_at = datetime.now(timezone.utc)
    analysis.error_message = None
    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    auto_explain = payload.auto_explain if payload is not None else True
    background_tasks.add_task(_run_analysis_job, analysis.id, db.get_bind(), normalized_scanners, auto_explain)
    return _serialize_analysis(analysis, project.name)


@router.get("", response_model=AnalysisListResponse)
def list_analyses(
    project_id: Optional[int] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AnalysisListResponse:
    """List analyses across the authenticated user's projects."""
    query = db.query(Analysis).join(Project, Analysis.project_id == Project.id)
    if current_user.role != "admin":
        query = query.filter(Project.owner_id == current_user.id)
    if project_id is not None:
        query = query.filter(Analysis.project_id == project_id)
    if status_filter:
        query = query.filter(Analysis.status == status_filter.strip().upper())

    total = query.count()
    items = (
        query.order_by(Analysis.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    project_ids = {a.project_id for a in items}
    proj_names = {
        p.id: p.name
        for p in db.query(Project).filter(Project.id.in_(project_ids)).all()
    } if project_ids else {}

    return AnalysisListResponse(
        items=[_serialize_analysis(a, proj_names.get(a.project_id)) for a in items],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/{analysis_id}", response_model=AnalysisOut)
def get_analysis(
    analysis_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AnalysisOut:
    """Get details for a specific analysis owned by the current user."""
    analysis, project = get_owned_analysis(db, analysis_id, current_user)
    return _serialize_analysis(analysis, project.name)


@router.get("/{analysis_id}/status", response_model=AnalysisStatusOut)
def get_analysis_status(
    analysis_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AnalysisStatusOut:
    """Poll execution status and per-scanner progress for an analysis."""
    analysis, _ = get_owned_analysis(db, analysis_id, current_user)
    try:
        scanner_status = json.loads(analysis.scanner_status) if analysis.scanner_status else {}
    except json.JSONDecodeError:
        scanner_status = {}
    return AnalysisStatusOut(
        id=analysis.id,
        project_id=analysis.project_id,
        status=analysis.status,
        scanner_status=scanner_status,
        error_message=analysis.error_message,
        total_vulnerabilities=analysis.total_vulnerabilities,
        started_at=analysis.started_at,
        completed_at=analysis.completed_at,
    )


@router.get("/{analysis_id}/vulnerabilities", response_model=VulnerabilityListResponse)
def get_analysis_vulnerabilities(
    analysis_id: int,
    severity: Optional[str] = Query(default=None),
    scanner: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> VulnerabilityListResponse:
    """List normalized vulnerabilities for an owned analysis."""
    analysis, project = get_owned_analysis(db, analysis_id, current_user)
    query = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.ai_suggestion))
        .filter(Vulnerability.analysis_id == analysis.id)
    )
    if severity:
        query = query.filter(Vulnerability.severity == severity.strip().upper())
    if scanner:
        query = query.filter(Vulnerability.scanner_name == scanner.strip().lower())
    if q:
        term = f"%{q.strip()}%"
        query = query.filter(
            or_(
                Vulnerability.title.ilike(term),
                Vulnerability.description.ilike(term),
                Vulnerability.file_path.ilike(term),
                Vulnerability.cwe_id.ilike(term),
            )
        )

    total = query.count()
    items = (
        query.order_by(Vulnerability.id.asc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return VulnerabilityListResponse(
        items=[
            VulnerabilityOut(
                id=v.id,
                analysis_id=v.analysis_id,
                project_id=project.id,
                project_name=project.name,
                title=v.title,
                description=v.description,
                severity=v.severity,
                vulnerability_type=v.vulnerability_type,
                file_path=v.file_path,
                line_number=v.line_number,
                cwe_id=v.cwe_id,
                scanner_name=v.scanner_name,
                recommendation=v.recommendation,
                evidence=v.evidence,
                created_at=v.created_at,
                ai_suggestion=AISuggestionOut.model_validate(v.ai_suggestion) if v.ai_suggestion else None,
            )
            for v in items
        ],
        total=total,
        page=page,
        page_size=page_size,
    )
