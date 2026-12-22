import json
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_user
from app.database.connection import get_db
from app.models.analysis import Analysis
from app.models.project import Project
from app.models.user import User
from app.schemas.analysis import AnalysisOut
from app.schemas.project import ProjectCreate, ProjectListResponse, ProjectOut, ProjectUpdate

router = APIRouter(prefix="/projects", tags=["Projects"])


def get_owned_project(db: Session, project_id: int, current_user: User) -> Project:
    """Fetch a project and enforce strict ownership (or admin) authorization."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    if project.owner_id != current_user.id and current_user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to this project.")
    return project


def _serialize_project(db: Session, project: Project) -> ProjectOut:
    analyses = (
        db.query(Analysis)
        .filter(Analysis.project_id == project.id)
        .order_by(Analysis.created_at.desc())
        .all()
    )
    latest_status = analyses[0].status if analyses else None
    total_vulns = sum(a.total_vulnerabilities for a in analyses if a.status == "COMPLETED")
    return ProjectOut(
        id=project.id,
        name=project.name,
        description=project.description,
        programming_language=project.programming_language,
        owner_id=project.owner_id,
        created_at=project.created_at,
        updated_at=project.updated_at,
        analyses_count=len(analyses),
        latest_analysis_status=latest_status,
        total_vulnerabilities=total_vulns,
    )


def _serialize_analysis(analysis: Analysis, project_name: Optional[str] = None) -> AnalysisOut:
    scanners = [s for s in (analysis.selected_scanners or "").split(",") if s]
    try:
        scanner_status = json.loads(analysis.scanner_status) if analysis.scanner_status else {}
    except json.JSONDecodeError:
        scanner_status = {}
    return AnalysisOut(
        id=analysis.id,
        project_id=analysis.project_id,
        project_name=project_name,
        status=analysis.status,
        scan_type=analysis.scan_type,
        source_filename=analysis.source_filename,
        selected_scanners=scanners,
        scanner_status=scanner_status,
        error_message=analysis.error_message,
        total_vulnerabilities=analysis.total_vulnerabilities,
        critical_count=analysis.critical_count,
        high_count=analysis.high_count,
        medium_count=analysis.medium_count,
        low_count=analysis.low_count,
        info_count=analysis.info_count,
        started_at=analysis.started_at,
        completed_at=analysis.completed_at,
        created_at=analysis.created_at,
    )


@router.get("", response_model=ProjectListResponse)
def list_projects(
    q: Optional[str] = Query(default=None, max_length=150),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ProjectListResponse:
    """List projects owned by the authenticated user with optional search and pagination."""
    query = db.query(Project).filter(Project.owner_id == current_user.id)
    if q:
        term = f"%{q.strip()}%"
        query = query.filter(
            or_(
                Project.name.ilike(term),
                Project.description.ilike(term),
                Project.programming_language.ilike(term),
            )
        )
    total = query.count()
    projects = (
        query.order_by(Project.updated_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return ProjectListResponse(
        items=[_serialize_project(db, p) for p in projects],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ProjectOut:
    """Create a new software project for the authenticated user."""
    project = Project(
        name=payload.name.strip(),
        description=payload.description.strip(),
        programming_language=payload.programming_language.strip(),
        owner_id=current_user.id,
    )
    db.add(project)
    db.commit()
    db.refresh(project)
    return _serialize_project(db, project)


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(
    project_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ProjectOut:
    """Retrieve a single project owned by the current user."""
    project = get_owned_project(db, project_id, current_user)
    return _serialize_project(db, project)


@router.put("/{project_id}", response_model=ProjectOut)
def update_project(
    project_id: int,
    payload: ProjectUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ProjectOut:
    """Update a project owned by the current user."""
    project = get_owned_project(db, project_id, current_user)
    if payload.name is not None:
        project.name = payload.name.strip()
    if payload.description is not None:
        project.description = payload.description.strip()
    if payload.programming_language is not None:
        project.programming_language = payload.programming_language.strip()
    db.add(project)
    db.commit()
    db.refresh(project)
    return _serialize_project(db, project)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(
    project_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    """Delete a project owned by the current user."""
    project = get_owned_project(db, project_id, current_user)
    db.delete(project)
    db.commit()


@router.get("/{project_id}/analyses", response_model=list[AnalysisOut])
def list_project_analyses(
    project_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[AnalysisOut]:
    """List analysis history for a specific owned project."""
    project = get_owned_project(db, project_id, current_user)
    analyses = (
        db.query(Analysis)
        .filter(Analysis.project_id == project.id)
        .order_by(Analysis.created_at.desc())
        .all()
    )
    return [_serialize_analysis(a, project.name) for a in analyses]
