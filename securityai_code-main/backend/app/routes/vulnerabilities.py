from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_
from sqlalchemy.orm import Session, joinedload

from app.core.dependencies import get_current_user
from app.database.connection import get_db
from app.models.analysis import Analysis
from app.models.project import Project
from app.models.user import User
from app.models.vulnerability import AISuggestion, Vulnerability
from app.schemas.vulnerability import AISuggestionOut, VulnerabilityListResponse, VulnerabilityOut
from app.services.ai_service import generate_vulnerability_guidance

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerabilities & AI"])


def _get_owned_vulnerability(db: Session, vuln_id: int, current_user: User) -> tuple[Vulnerability, Project]:
    vuln = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.ai_suggestion))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if vuln is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found.")
    analysis = db.query(Analysis).filter(Analysis.id == vuln.analysis_id).first()
    if analysis is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent analysis not found.")
    project = db.query(Project).filter(Project.id == analysis.project_id).first()
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent project not found.")
    if project.owner_id != current_user.id and current_user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to this vulnerability.")
    return vuln, project


def _serialize_vulnerability(v: Vulnerability, project: Optional[Project] = None) -> VulnerabilityOut:
    return VulnerabilityOut(
        id=v.id,
        analysis_id=v.analysis_id,
        project_id=project.id if project else None,
        project_name=project.name if project else None,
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


@router.get("", response_model=VulnerabilityListResponse)
def list_vulnerabilities(
    severity: Optional[str] = Query(default=None),
    scanner: Optional[str] = Query(default=None),
    project_id: Optional[int] = Query(default=None),
    analysis_id: Optional[int] = Query(default=None),
    q: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> VulnerabilityListResponse:
    """List vulnerabilities across all projects owned by the authenticated user."""
    query = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.ai_suggestion))
        .join(Analysis, Vulnerability.analysis_id == Analysis.id)
        .join(Project, Analysis.project_id == Project.id)
    )
    if current_user.role != "admin":
        query = query.filter(Project.owner_id == current_user.id)
    if severity:
        query = query.filter(Vulnerability.severity == severity.strip().upper())
    if scanner:
        query = query.filter(Vulnerability.scanner_name == scanner.strip().lower())
    if project_id is not None:
        query = query.filter(Project.id == project_id)
    if analysis_id is not None:
        query = query.filter(Analysis.id == analysis_id)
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
        query.order_by(Vulnerability.created_at.desc(), Vulnerability.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    a_ids = {v.analysis_id for v in items}
    analysis_to_project: dict[int, Project] = {}
    if a_ids:
        rows = (
            db.query(Analysis.id, Project)
            .join(Project, Analysis.project_id == Project.id)
            .filter(Analysis.id.in_(a_ids))
            .all()
        )
        analysis_to_project = {aid: proj for aid, proj in rows}

    return VulnerabilityListResponse(
        items=[_serialize_vulnerability(v, analysis_to_project.get(v.analysis_id)) for v in items],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/{vulnerability_id}", response_model=VulnerabilityOut)
def get_vulnerability(
    vulnerability_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> VulnerabilityOut:
    """Get a single vulnerability and its AI suggestion if generated."""
    vuln, project = _get_owned_vulnerability(db, vulnerability_id, current_user)
    return _serialize_vulnerability(vuln, project)


def _upsert_ai_suggestion(db: Session, vuln: Vulnerability, force_refresh: bool = False) -> AISuggestion:
    if vuln.ai_suggestion is not None and not force_refresh:
        return vuln.ai_suggestion

    ai_res = generate_vulnerability_guidance(vuln)
    if vuln.ai_suggestion is None:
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
    else:
        suggestion = vuln.ai_suggestion
        suggestion.explanation = ai_res.explanation
        suggestion.impact = ai_res.impact
        suggestion.root_cause = ai_res.root_cause
        suggestion.suggested_fix = ai_res.suggested_fix
        suggestion.secure_pattern = ai_res.secure_pattern
        suggestion.priority = ai_res.priority
        suggestion.is_fallback = ai_res.is_fallback
        suggestion.disclaimer = ai_res.disclaimer
        db.add(suggestion)
    db.commit()
    db.refresh(suggestion)
    return suggestion


@router.post("/{vulnerability_id}/explain", response_model=AISuggestionOut)
def explain_vulnerability(
    vulnerability_id: int,
    force_refresh: bool = Query(default=False),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AISuggestionOut:
    """Generate or retrieve an AI security explanation for a verified vulnerability."""
    vuln, _ = _get_owned_vulnerability(db, vulnerability_id, current_user)
    suggestion = _upsert_ai_suggestion(db, vuln, force_refresh=force_refresh)
    return AISuggestionOut.model_validate(suggestion)


@router.post("/{vulnerability_id}/suggest-fix", response_model=AISuggestionOut)
def suggest_vulnerability_fix(
    vulnerability_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AISuggestionOut:
    """Generate or refresh remediation guidance and secure code pattern for a vulnerability."""
    vuln, _ = _get_owned_vulnerability(db, vulnerability_id, current_user)
    suggestion = _upsert_ai_suggestion(db, vuln, force_refresh=True)
    return AISuggestionOut.model_validate(suggestion)
