from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class AnalysisStartRequest(BaseModel):
    scanners: Optional[List[str]] = Field(
        default=None,
        description="Optional list of scanners to execute: bandit, semgrep, gitleaks, osv",
    )
    auto_explain: bool = Field(
        default=True,
        description="Automatically generate AI explanations for discovered vulnerabilities",
    )


class AnalysisOut(BaseModel):
    id: int
    project_id: int
    project_name: Optional[str] = None
    status: str
    scan_type: str
    source_filename: Optional[str] = None
    selected_scanners: List[str] = Field(default_factory=list)
    scanner_status: Dict[str, Any] = Field(default_factory=dict)
    error_message: Optional[str] = None
    total_vulnerabilities: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class AnalysisStatusOut(BaseModel):
    id: int
    project_id: int
    status: str
    scanner_status: Dict[str, Any] = Field(default_factory=dict)
    error_message: Optional[str] = None
    total_vulnerabilities: int
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None


class AnalysisListResponse(BaseModel):
    items: List[AnalysisOut]
    total: int
    page: int
    page_size: int


class ScannerAvailabilityItem(BaseModel):
    name: str
    available: bool
    mode: str
    details: str


class ScannerAvailabilityOut(BaseModel):
    execution_mode: str
    docker_available: bool
    scanners: List[ScannerAvailabilityItem]
